package store

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	leanrein "github.com/tjm8874/LeanRein"
)

func canonicalWorkspacePath(p string) string {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return ""
	}
	if abs, err := filepath.Abs(trimmed); err == nil {
		trimmed = abs
	}
	if real, err := filepath.EvalSymlinks(trimmed); err == nil {
		return filepath.Clean(real)
	}
	return filepath.Clean(trimmed)
}

const legacyV120ConsumeApprovalTrigger = `CREATE TRIGGER external_effects_consume_approval
AFTER INSERT ON external_effects
WHEN NEW.approval_id IS NOT NULL AND NEW.approval_id != ''
BEGIN
  SELECT CASE
    WHEN NOT EXISTS (
      SELECT 1 FROM approvals a
       WHERE a.approval_id = NEW.approval_id
         AND a.project_id = NEW.project_id
         AND a.status = 'approved'
         AND a.consumed_by_effect_id IS NULL
    )
    THEN RAISE(ABORT, 'external_effects.approval_id requires an approved unconsumed approval in same project')
  END;
  UPDATE approvals
     SET consumed_by_effect_id = NEW.effect_id
   WHERE approval_id = NEW.approval_id AND consumed_by_effect_id IS NULL;
END;`

const legacyV121ConsumeApprovalTrigger = `CREATE TRIGGER external_effects_consume_approval
AFTER INSERT ON external_effects
WHEN (NEW.approval_id IS NOT NULL AND NEW.approval_id != '')
  OR (NEW.target_kind IN ('webhook_send','connector_write','channel_forward')
      AND NEW.run_id IS NOT NULL
      AND EXISTS (SELECT 1 FROM runs r WHERE r.run_id = NEW.run_id AND r.taint_class = 'external'))
BEGIN
  SELECT CASE
    WHEN NEW.approval_id IS NULL OR NEW.approval_id = ''
    THEN RAISE(ABORT, 'external_effects from external-tainted run requires explicit approval_id')
    WHEN NOT EXISTS (
      SELECT 1 FROM approvals a
       WHERE a.approval_id = NEW.approval_id
         AND a.project_id = NEW.project_id
         AND a.status = 'approved'
         AND a.consumed_by_effect_id IS NULL
         AND a.hard_expires_at > unixepoch()
         AND (a.run_id IS NULL OR a.run_id = NEW.run_id)
         AND (a.canonical_args_hash = '' OR a.canonical_args_hash = NEW.canonical_req_sha256)
    )
    THEN RAISE(ABORT, 'external_effects.approval_id requires valid, unexpired, matching-hash/run unconsumed approval')
  END;
  UPDATE approvals
     SET consumed_by_effect_id = NEW.effect_id
   WHERE approval_id = NEW.approval_id AND consumed_by_effect_id IS NULL;
END;`

// migrateLegacyIfKnownUnlocked upgrades known legitimate v1.0.0–v1.3.2 SQLite DBs
// transactionally to the current schema (52/62/50) after verifying legacy trigger integrity (#48, #55, #71, #75).
func (s *Store) migrateLegacyIfKnownUnlocked(ctx context.Context) error {
	reg, _, trg, err := s.schemaCountsUnlocked(ctx)
	if err != nil || !((reg == 51 && trg == 48) || (reg == 52 && trg == 50)) {
		return fmt.Errorf("unrecognized legacy schema counts (reg=%d trg=%d, expected 51/48 or 52/50)", reg, trg)
	}
	var migVer string
	if err := s.db.QueryRowContext(ctx, "SELECT CAST(version AS TEXT) FROM schema_migrations ORDER BY applied_at DESC LIMIT 1").Scan(&migVer); err != nil || (migVer != "95" && migVer != "0.9.5" && migVer != "120" && migVer != "121") {
		return fmt.Errorf("unrecognized legacy schema_migrations version %q", migVer)
	}
	canonTrgs := map[string]string{}
	canonRaw := map[string]string{}
	for _, stmt := range extractCreateTriggerStatements(leanrein.SchemaSQL) {
		if name := triggerNameFromDDL(stmt); name != "" {
			canonTrgs[name] = normalizeSQL(stmt)
			canonRaw[name] = stmt
		}
	}
	v120ApprNorm := normalizeSQL(legacyV120ConsumeApprovalTrigger)
	v121ApprNorm := normalizeSQL(legacyV121ConsumeApprovalTrigger)
	rows, err := s.db.QueryContext(ctx, "SELECT name, sql FROM sqlite_master WHERE type='trigger'")
	if err != nil {
		return err
	}
	var existingTrgs []string
	upgradeConsumeTrg := false
	for rows.Next() {
		var name, sqlText string
		if rows.Scan(&name, &sqlText) == nil {
			want, ok := canonTrgs[name]
			norm := normalizeSQL(sqlText)
			if reg == 52 && trg == 50 && name == "external_effects_consume_approval" && (norm == v120ApprNorm || norm == v121ApprNorm) {
				upgradeConsumeTrg = true
			} else if !ok || norm != want {
				rows.Close()
				return fmt.Errorf("legacy trigger %q failed integrity verification prior to migration", name)
			}
			existingTrgs = append(existingTrgs, name)
		}
	}
	rows.Close()
	if reg == 52 && trg == 50 {
		if len(existingTrgs) != 50 || !upgradeConsumeTrg {
			return fmt.Errorf("v1.2.x/v1.3.x migration requires exact known external_effects_consume_approval definition")
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		if _, err := tx.ExecContext(ctx, "DROP TRIGGER external_effects_consume_approval"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, canonRaw["external_effects_consume_approval"]); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT OR REPLACE INTO schema_migrations(version, applied_at) VALUES (140, ?)", time.Now().Unix()); err != nil {
			return err
		}
		return tx.Commit()
	}
	if len(existingTrgs) != 48 {
		return fmt.Errorf("expected 48 verified legacy triggers, got %d", len(existingTrgs))
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	colExists := func(tbl, col string) bool {
		r2, e := tx.QueryContext(ctx, "PRAGMA table_info("+tbl+")")
		if e != nil {
			return false
		}
		defer r2.Close()
		for r2.Next() {
			var cid, notnull, pk int
			var name, ctype string
			var dflt sql.NullString
			if r2.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk) == nil && name == col {
				return true
			}
		}
		return false
	}

	if !colExists("approvals", "summary_sha256") {
		if _, err := tx.ExecContext(ctx, "ALTER TABLE approvals ADD COLUMN summary_sha256 TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE approvals SET status = 'expired' WHERE status = 'pending' AND summary_sha256 = ''"); err != nil {
			return err
		}
	}
	for _, alt := range []struct{ tbl, col, ddl string }{
		{"approval_challenges", "summary_sha256", "ALTER TABLE approval_challenges ADD COLUMN summary_sha256 TEXT NOT NULL DEFAULT ''"},
		{"paired_devices", "last_sign_count", "ALTER TABLE paired_devices ADD COLUMN last_sign_count INTEGER NOT NULL DEFAULT 0"},
		{"approvals", "consumed_by_effect_id", "ALTER TABLE approvals ADD COLUMN consumed_by_effect_id TEXT"},
		{"merge_queue", "head_sha", "ALTER TABLE merge_queue ADD COLUMN head_sha TEXT NOT NULL DEFAULT ''"},
		{"runs", "loop_state_json", "ALTER TABLE runs ADD COLUMN loop_state_json TEXT NOT NULL DEFAULT '{}'"},
		{"events", "taint_class", "ALTER TABLE events ADD COLUMN taint_class TEXT NOT NULL DEFAULT 'none'"},
		{"external_effects", "approval_id", "ALTER TABLE external_effects ADD COLUMN approval_id TEXT"},
	} {
		if !colExists(alt.tbl, alt.col) {
			if _, err := tx.ExecContext(ctx, alt.ddl); err != nil {
				return err
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS api_idempotency (
		principal_id TEXT NOT NULL, idem_key TEXT NOT NULL, method TEXT NOT NULL, route TEXT NOT NULL,
		fingerprint_sha256 TEXT NOT NULL, state TEXT NOT NULL CHECK (state IN ('in_progress','completed')),
		status_code INTEGER NOT NULL DEFAULT 0, response_json TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
		PRIMARY KEY (principal_id, idem_key, method, route)
	)`); err != nil {
		return err
	}

	existingSet := map[string]bool{}
	for _, n := range existingTrgs {
		existingSet[n] = true
	}
	for _, stmt := range extractCreateTriggerStatements(leanrein.SchemaSQL) {
		if !existingSet[triggerNameFromDDL(stmt)] {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("create new trigger: %w", err)
			}
		}
	}
	if _, err := tx.ExecContext(ctx, "INSERT OR REPLACE INTO schema_migrations(version, applied_at) VALUES (120, ?)", time.Now().Unix()); err != nil {
		return err
	}
	return tx.Commit()
}

func normalizeSQL(s string) string {
	return strings.TrimSuffix(strings.Join(strings.Fields(s), " "), ";")
}

func triggerNameFromDDL(stmt string) string {
	fields := strings.Fields(stmt)
	if len(fields) >= 3 && strings.EqualFold(fields[0], "CREATE") && strings.EqualFold(fields[1], "TRIGGER") {
		return fields[2]
	}
	return ""
}

// extractCreateTriggerStatements parses complete `CREATE TRIGGER ... BEGIN ... END;` blocks,
// tracking nested `CASE ... END` depth outside single-quoted string literals (#55, #75).
func extractCreateTriggerStatements(schema string) []string {
	var out []string
	i, n := 0, len(schema)
	for i < n {
		rel := strings.Index(schema[i:], "CREATE TRIGGER ")
		if rel < 0 {
			break
		}
		start := i + rel
		j := start
		depth := 0
		inStr := false
		for j < n {
			if inStr {
				if schema[j] == '\'' {
					if j+1 < n && schema[j+1] == '\'' {
						j += 2
						continue
					}
					inStr = false
				}
				j++
				continue
			}
			if schema[j] == '\'' {
				inStr = true
				j++
				continue
			}
			if (schema[j] >= 'A' && schema[j] <= 'Z') || (schema[j] >= 'a' && schema[j] <= 'z') || schema[j] == '_' {
				wStart := j
				for j < n && ((schema[j] >= 'A' && schema[j] <= 'Z') || (schema[j] >= 'a' && schema[j] <= 'z') || (schema[j] >= '0' && schema[j] <= '9') || schema[j] == '_') {
					j++
				}
				word := strings.ToUpper(schema[wStart:j])
				if word == "BEGIN" || word == "CASE" {
					depth++
				} else if word == "END" && depth > 0 {
					depth--
					if depth == 0 {
						for j < n && (schema[j] == ' ' || schema[j] == '\t' || schema[j] == '\r' || schema[j] == '\n') {
							j++
						}
						if j < n && schema[j] == ';' {
							j++
							out = append(out, strings.TrimSpace(schema[start:j]))
							break
						}
					}
				}
				continue
			}
			j++
		}
		i = j
	}
	return out
}
