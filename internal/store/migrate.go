package store

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	leanrein "github.com/tjm8874/LeanRein"
	"github.com/tjm8874/LeanRein/internal/policy"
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

const legacyV140ConsumeApprovalTrigger = `CREATE TRIGGER external_effects_consume_approval
AFTER INSERT ON external_effects
WHEN (NEW.approval_id IS NOT NULL AND NEW.approval_id != '')
  OR (NEW.target_kind IN ('webhook_send','connector_write','channel_forward')
      AND EXISTS (SELECT 1 FROM runs r WHERE r.run_id = COALESCE(NEW.run_id, NEW.run_id_audit) AND r.taint_class = 'external'))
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
         AND a.canonical_args_hash != ''
         AND a.canonical_args_hash = NEW.canonical_req_sha256
    )
    THEN RAISE(ABORT, 'external_effects.approval_id requires valid, unexpired, matching-hash/run unconsumed approval')
  END;
  UPDATE approvals
     SET consumed_by_effect_id = NEW.effect_id
   WHERE approval_id = NEW.approval_id AND consumed_by_effect_id IS NULL;
END;`

const legacyV180PeerDispatchEgressGuardUpd = `CREATE TRIGGER peer_dispatch_egress_guard_upd
BEFORE UPDATE OF status, connector_id, project_id, run_id ON external_effects
WHEN NEW.target_kind = 'peer_dispatch' AND NEW.status NOT IN ('canceled_before_dispatch','failed')
BEGIN
  SELECT CASE
    WHEN NEW.connector_id IS NULL
      OR (SELECT enabled FROM peer_connectors WHERE connector_id = NEW.connector_id) IS NOT 1
    THEN RAISE(ABORT, 'peer_dispatch requires an enabled peer_connector')
    WHEN (SELECT trust_zone FROM peer_connectors WHERE connector_id = NEW.connector_id) = 'external_cloud'
      AND (
        (SELECT inference_egress FROM projects WHERE id = NEW.project_id) IS NOT 'cloud_allowed'
        OR (SELECT channel_connector_egress FROM projects WHERE id = NEW.project_id) IS 'none'
      )
    THEN RAISE(ABORT, 'peer_dispatch violates project 2-axis egress policy')
    WHEN (SELECT transport FROM peer_connectors WHERE connector_id = NEW.connector_id) = 'official_harness_acp'
      AND (
        NEW.run_id IS NULL
        OR (SELECT requester_principal_id FROM runs WHERE run_id = NEW.run_id)
           IS NOT (SELECT owner_principal_id FROM peer_connectors WHERE connector_id = NEW.connector_id)
      )
    THEN RAISE(ABORT, 'official_harness_acp requires non-null run_id owned by the connector owner_principal_id')
  END;
END;`

type canonicalSchemaObjects struct {
	tables        map[string]string
	indexes       map[string]string
	triggers      map[string]string
	indexesByTbl  map[string][]string
	triggersByTbl map[string][]string
}

// loadCanonicalSchemaObjects executes embedded db/schema.sql in an isolated in-memory
// SQLite DB and reads exact canonical DDL directly from sqlite_master (#92, #98-7).
func loadCanonicalSchemaObjects(ctx context.Context) (*canonicalSchemaObjects, error) {
	mem, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return nil, err
	}
	defer mem.Close()
	if _, err := mem.ExecContext(ctx, leanrein.SchemaSQL); err != nil {
		return nil, fmt.Errorf("init in-memory canonical schema: %w", err)
	}
	out := &canonicalSchemaObjects{
		tables:        map[string]string{},
		indexes:       map[string]string{},
		triggers:      map[string]string{},
		indexesByTbl:  map[string][]string{},
		triggersByTbl: map[string][]string{},
	}
	rows, err := mem.QueryContext(ctx,
		`SELECT type, name, tbl_name, COALESCE(sql, '')
		   FROM sqlite_master
		  WHERE type IN ('table', 'index', 'trigger')
		    AND name NOT LIKE 'sqlite_%'
		    AND COALESCE(sql, '') != ''
		  ORDER BY type ASC, name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var kind, name, tbl, sqlText string
		if err := rows.Scan(&kind, &name, &tbl, &sqlText); err != nil {
			return nil, err
		}
		switch kind {
		case "table":
			out.tables[name] = sqlText
		case "index":
			out.indexes[name] = sqlText
			out.indexesByTbl[tbl] = append(out.indexesByTbl[tbl], sqlText)
		case "trigger":
			out.triggers[name] = sqlText
			out.triggersByTbl[tbl] = append(out.triggersByTbl[tbl], sqlText)
		}
	}
	return out, rows.Err()
}

func tableColumnsOn(ctx context.Context, q sqlQueryer, tbl string) ([]string, error) {
	rows, err := q.QueryContext(ctx, "PRAGMA table_info("+tbl+")")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var cols []string
	for rows.Next() {
		var cid, notnull, pk int
		var name, ctype string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		cols = append(cols, name)
	}
	return cols, rows.Err()
}

// rebuildTableCanonical performs SQLite's 12-step table rebuild inside an active
// transaction so sqlite_master.sql matches canonical db/schema.sql byte-for-byte (#92).
func rebuildTableCanonical(ctx context.Context, tx *sql.Tx, tbl string, canon *canonicalSchemaObjects) error {
	oldCols, err := tableColumnsOn(ctx, tx, tbl)
	if err != nil {
		return err
	}
	tmp := "__mig_old_" + tbl
	if _, err := tx.ExecContext(ctx, "ALTER TABLE "+tbl+" RENAME TO "+tmp); err != nil {
		return fmt.Errorf("rename %s: %w", tbl, err)
	}
	if _, err := tx.ExecContext(ctx, canon.tables[tbl]); err != nil {
		return fmt.Errorf("recreate %s: %w", tbl, err)
	}
	newCols, err := tableColumnsOn(ctx, tx, tbl)
	if err != nil {
		return err
	}
	newSet := map[string]bool{}
	for _, c := range newCols {
		newSet[c] = true
	}
	var common []string
	for _, c := range oldCols {
		if newSet[c] {
			common = append(common, c)
		}
	}
	if len(common) > 0 {
		colList := strings.Join(common, ", ")
		if _, err := tx.ExecContext(ctx, "INSERT INTO "+tbl+"("+colList+") SELECT "+colList+" FROM "+tmp); err != nil {
			return fmt.Errorf("copy rows for %s: %w", tbl, err)
		}
	}
	if _, err := tx.ExecContext(ctx, "DROP TABLE "+tmp); err != nil {
		return fmt.Errorf("drop temp %s: %w", tmp, err)
	}
	for _, idxDDL := range canon.indexesByTbl[tbl] {
		if _, err := tx.ExecContext(ctx, idxDDL); err != nil {
			return fmt.Errorf("recreate index on %s: %w", tbl, err)
		}
	}
	return nil
}

// migrateLegacyIfKnownUnlocked upgrades known legitimate v1.0.0–v1.8.0 SQLite DBs
// transactionally to the current Lean-governed schema (52/62/53) and verifies kernel integrity
// INSIDE the transaction BEFORE committing (#48, #55, #71, #75, #92, #116, #117, #127).
func (s *Store) migrateLegacyIfKnownUnlocked(ctx context.Context) error {
	reg, _, trg, err := s.schemaCountsUnlocked(ctx)
	isLegacyV110 := reg == policy.LegacyV110RegularTables && trg == policy.LegacyV110Triggers
	isLegacyV120To170 := reg == policy.LegacyV120RegularTables && trg == policy.LegacyV120Triggers
	isLegacyV180To111 := reg == policy.CanonicalRegularTables && trg == policy.LegacyV180Triggers
	isLegacyV1120 := reg == policy.CanonicalRegularTables && (trg == policy.LegacyV1120Triggers || trg == policy.LegacyV1140Triggers || trg == policy.CanonicalTriggers)
	if err != nil || !(isLegacyV110 || isLegacyV120To170 || isLegacyV180To111 || isLegacyV1120) {
		return fmt.Errorf("unrecognized legacy schema counts (reg=%d trg=%d, expected %d/%d, %d/%d, %d/%d, %d/%d, or %d/%d)",
			reg, trg, policy.LegacyV110RegularTables, policy.LegacyV110Triggers,
			policy.LegacyV120RegularTables, policy.LegacyV120Triggers,
			policy.CanonicalRegularTables, policy.LegacyV180Triggers,
			policy.CanonicalRegularTables, policy.LegacyV1120Triggers,
			policy.CanonicalRegularTables, policy.CanonicalTriggers)
	}
	var migVer string
	if err := s.db.QueryRowContext(ctx, "SELECT CAST(version AS TEXT) FROM schema_migrations ORDER BY applied_at DESC LIMIT 1").Scan(&migVer); err != nil ||
		(migVer != "95" && migVer != "0.9.5" && migVer != "120" && migVer != "121" && migVer != "140" && migVer != "150" && migVer != "180" && migVer != "190" && migVer != "1120" && migVer != "1121") {
		return fmt.Errorf("unrecognized legacy schema_migrations version %q", migVer)
	}
	canon, err := loadCanonicalSchemaObjects(ctx)
	if err != nil {
		return err
	}
	knownConsume := map[string]bool{
		normalizeSQL(legacyV120ConsumeApprovalTrigger): true,
		normalizeSQL(legacyV121ConsumeApprovalTrigger): true,
		normalizeSQL(legacyV140ConsumeApprovalTrigger): true,
	}
	knownLegacyEgressUpd := normalizeSQL(legacyV180PeerDispatchEgressGuardUpd)
	rows, err := s.db.QueryContext(ctx, "SELECT name, sql FROM sqlite_master WHERE type='trigger'")
	if err != nil {
		return err
	}
	existingTrgs := map[string]string{}
	upgradeConsumeTrg := false
	upgradeEgressUpdTrg := false
	for rows.Next() {
		var name, sqlText string
		if rows.Scan(&name, &sqlText) == nil {
			want, ok := canon.triggers[name]
			norm := normalizeSQL(sqlText)
			if name == "external_effects_consume_approval" && knownConsume[norm] {
				upgradeConsumeTrg = true
			} else if name == "peer_dispatch_egress_guard_upd" && norm == knownLegacyEgressUpd {
				upgradeEgressUpdTrg = true
			} else if !ok || norm != normalizeSQL(want) {
				rows.Close()
				return fmt.Errorf("legacy trigger %q failed integrity verification prior to migration", name)
			}
			existingTrgs[name] = sqlText
		}
	}
	rows.Close()

	if isLegacyV120To170 || isLegacyV180To111 || isLegacyV1120 {
		if isLegacyV120To170 && len(existingTrgs) != policy.LegacyV120Triggers {
			return fmt.Errorf("v1.2.x-v1.7.x migration requires %d verified triggers, got %d", policy.LegacyV120Triggers, len(existingTrgs))
		}
		if isLegacyV180To111 && len(existingTrgs) != policy.LegacyV180Triggers {
			return fmt.Errorf("v1.8.0-v1.11.0 migration requires %d verified triggers, got %d", policy.LegacyV180Triggers, len(existingTrgs))
		}
		if isLegacyV1120 && len(existingTrgs) != policy.LegacyV1120Triggers && len(existingTrgs) != policy.LegacyV1140Triggers && len(existingTrgs) != policy.CanonicalTriggers {
			return fmt.Errorf("v1.12.0-v1.15.0 migration requires %d, %d, or %d verified triggers, got %d", policy.LegacyV1120Triggers, policy.LegacyV1140Triggers, policy.CanonicalTriggers, len(existingTrgs))
		}
		existingIdxs := map[string]bool{}
		if idxRows, iErr := s.db.QueryContext(ctx, "SELECT name FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_%'"); iErr == nil {
			for idxRows.Next() {
				var iname string
				if idxRows.Scan(&iname) == nil {
					existingIdxs[iname] = true
				}
			}
			idxRows.Close()
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		if upgradeConsumeTrg {
			if _, err := tx.ExecContext(ctx, "DROP TRIGGER external_effects_consume_approval"); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, canon.triggers["external_effects_consume_approval"]); err != nil {
				return err
			}
		}
		if upgradeEgressUpdTrg {
			if _, err := tx.ExecContext(ctx, "DROP TRIGGER peer_dispatch_egress_guard_upd"); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, canon.triggers["peer_dispatch_egress_guard_upd"]); err != nil {
				return err
			}
		}
		for name, ddl := range canon.indexes {
			if !existingIdxs[name] {
				if _, err := tx.ExecContext(ctx, ddl); err != nil {
					return fmt.Errorf("create canonical index %s: %w", name, err)
				}
			}
		}
		for name, ddl := range canon.triggers {
			if _, exists := existingTrgs[name]; !exists {
				if _, err := tx.ExecContext(ctx, ddl); err != nil {
					return fmt.Errorf("create canonical trigger %s: %w", name, err)
				}
			}
		}
		if _, err := tx.ExecContext(ctx, "INSERT OR REPLACE INTO schema_migrations(version, applied_at) VALUES (1121, ?)", time.Now().Unix()); err != nil {
			return err
		}
		if _, _, _, _, err := verifyKernelIntegrityOn(ctx, tx); err != nil {
			return fmt.Errorf("post-migration integrity check failed (rolled back): %w", err)
		}
		return tx.Commit()
	}

	if len(existingTrgs) != policy.LegacyV110Triggers {
		return fmt.Errorf("expected %d verified legacy triggers, got %d", policy.LegacyV110Triggers, len(existingTrgs))
	}

	// Disable FK enforcement and enable legacy_alter_table only for the atomic 12-step table rebuild,
	// so ALTER TABLE RENAME never rewrites REFERENCES clauses in sibling tables (#92).
	if _, err := s.db.ExecContext(ctx, "PRAGMA foreign_keys = OFF; PRAGMA legacy_alter_table = ON;"); err != nil {
		return err
	}
	defer func() {
		_, _ = s.db.ExecContext(ctx, "PRAGMA legacy_alter_table = OFF; PRAGMA foreign_keys = ON;")
	}()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// Drop all 48 verified legacy triggers before 12-step table rebuilds, then recreate all 50 canonical triggers.
	for name := range existingTrgs {
		if _, err := tx.ExecContext(ctx, "DROP TRIGGER "+name); err != nil {
			return fmt.Errorf("drop legacy trigger %s: %w", name, err)
		}
	}

	// Rebuild every existing non-FTS table whose DDL differs from canonical db/schema.sql (#92).
	for tbl, wantDDL := range canon.tables {
		if strings.Contains(tbl, "_fts") {
			continue
		}
		var curDDL string
		err := tx.QueryRowContext(ctx, "SELECT COALESCE(sql, '') FROM sqlite_master WHERE type='table' AND name=?", tbl).Scan(&curDDL)
		if err == sql.ErrNoRows {
			if _, err := tx.ExecContext(ctx, wantDDL); err != nil {
				return fmt.Errorf("create canonical table %s: %w", tbl, err)
			}
			for _, idxDDL := range canon.indexesByTbl[tbl] {
				if _, err := tx.ExecContext(ctx, idxDDL); err != nil {
					return fmt.Errorf("create index on %s: %w", tbl, err)
				}
			}
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect legacy table %s: %w", tbl, err)
		}
		if curDDL != wantDDL {
			if err := rebuildTableCanonical(ctx, tx, tbl, canon); err != nil {
				return err
			}
		}
	}
	if _, err := tx.ExecContext(ctx, "UPDATE approvals SET status = 'expired' WHERE status = 'pending' AND summary_sha256 = ''"); err != nil {
		return err
	}
	// (#112) Preserve monotonic taint on migrated v1.1.0 events by inheriting bound run taint_class
	// (and conservatively marking orphan tool_result events as external).
	if _, err := tx.ExecContext(ctx,
		`UPDATE events
		    SET taint_class = COALESCE(
		      (SELECT r.taint_class FROM runs r WHERE r.run_id = events.run_id),
		      CASE WHEN kind = 'tool_result' THEN 'external' ELSE 'none' END
		    )
		  WHERE taint_class = 'none'
		    AND (run_id IS NOT NULL OR kind = 'tool_result')`,
	); err != nil {
		return fmt.Errorf("backfill migrated events taint_class: %w", err)
	}
	existingIdxsV110 := map[string]bool{}
	if idxRows, iErr := tx.QueryContext(ctx, "SELECT name FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_%'"); iErr == nil {
		for idxRows.Next() {
			var iname string
			if idxRows.Scan(&iname) == nil {
				existingIdxsV110[iname] = true
			}
		}
		idxRows.Close()
	}
	for name, ddl := range canon.indexes {
		if !existingIdxsV110[name] {
			if _, err := tx.ExecContext(ctx, ddl); err != nil {
				return fmt.Errorf("create canonical index %s: %w", name, err)
			}
		}
	}
	for name, ddl := range canon.triggers {
		if _, err := tx.ExecContext(ctx, ddl); err != nil {
			return fmt.Errorf("create canonical trigger %s: %w", name, err)
		}
	}
	if _, err := tx.ExecContext(ctx, "INSERT OR REPLACE INTO schema_migrations(version, applied_at) VALUES (1121, ?)", time.Now().Unix()); err != nil {
		return err
	}
	// (#112, #126) Verify foreign key consistency after table rebuilds before commit and report offending rows.
	fkRows, err := tx.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return fmt.Errorf("post-migration foreign_key_check: %w", err)
	}
	var fkViolations []string
	for fkRows.Next() {
		var tbl, parent string
		var rowid sql.NullInt64
		var fkid int
		if scanErr := fkRows.Scan(&tbl, &rowid, &parent, &fkid); scanErr == nil {
			fkViolations = append(fkViolations, fmt.Sprintf("%s(rowid=%d)->%s", tbl, rowid.Int64, parent))
		} else {
			fkViolations = append(fkViolations, "unknown_fk_row")
		}
	}
	fkRows.Close()
	if len(fkViolations) > 0 {
		return fmt.Errorf("post-migration foreign_key_check detected integrity violation [%s] (rolled back)", strings.Join(fkViolations, ", "))
	}
	// Verify full kernel integrity BEFORE committing so failed migrations roll back cleanly (#92).
	if _, _, _, _, err := verifyKernelIntegrityOn(ctx, tx); err != nil {
		return fmt.Errorf("post-migration integrity check failed (rolled back): %w", err)
	}
	return tx.Commit()
}

func normalizeSQL(s string) string {
	return strings.TrimSuffix(strings.Join(strings.Fields(s), " "), ";")
}
