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

// migrateLegacyIfKnownUnlocked upgrades known legitimate v1.0.0–v1.1.0 SQLite DBs
// transactionally to the v1.2.0 schema (52/62/50) after verifying legacy trigger integrity (#48, #55).
func (s *Store) migrateLegacyIfKnownUnlocked(ctx context.Context) error {
	reg, _, trg, err := s.schemaCountsUnlocked(ctx)
	if err != nil || reg != 51 || trg != 48 {
		return fmt.Errorf("unrecognized legacy schema counts (reg=%d trg=%d, expected 51/48)", reg, trg)
	}
	var migVer string
	if err := s.db.QueryRowContext(ctx, "SELECT CAST(version AS TEXT) FROM schema_migrations ORDER BY applied_at DESC LIMIT 1").Scan(&migVer); err != nil || (migVer != "95" && migVer != "0.9.5") {
		return fmt.Errorf("unrecognized legacy schema_migrations version %q", migVer)
	}
	// (#55) Verify all 48 existing legacy triggers match canonical schema SQL BEFORE migrating (anti-tamper)
	canonTrgs := map[string]string{}
	for _, stmt := range extractCreateTriggerStatements(leanrein.SchemaSQL) {
		if name := triggerNameFromDDL(stmt); name != "" {
			canonTrgs[name] = normalizeSQL(stmt)
		}
	}
	rows, err := s.db.QueryContext(ctx, "SELECT name, sql FROM sqlite_master WHERE type='trigger'")
	if err != nil {
		return err
	}
	var existingTrgs []string
	for rows.Next() {
		var name, sqlText string
		if rows.Scan(&name, &sqlText) == nil {
			want, ok := canonTrgs[name]
			if !ok || normalizeSQL(sqlText) != want {
				rows.Close()
				return fmt.Errorf("legacy trigger %q failed integrity verification prior to migration", name)
			}
			existingTrgs = append(existingTrgs, name)
		}
	}
	rows.Close()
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

func extractCreateTriggerStatements(schema string) []string {
	var out []string
	rest := schema
	for {
		idx := strings.Index(rest, "CREATE TRIGGER ")
		if idx < 0 {
			break
		}
		rest = rest[idx:]
		endIdx := strings.Index(rest, "END;")
		if endIdx < 0 {
			break
		}
		out = append(out, strings.TrimSpace(rest[:endIdx+4]))
		rest = rest[endIdx+4:]
	}
	return out
}
