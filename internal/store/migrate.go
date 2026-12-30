package store

import (
	"context"
	"crypto/sha256"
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

// v2.0.2 had neither initial-state nor reverse ledger guards. Pin all
// changed definitions and forbid new names in a reduced-count database.
var legacy202SHA = map[string]string{
	"external_effects_consume_approval":  "7726c134ece53f78b00eb11524cce1aa670d4c10bc4e6ae36b388d4b711cdbd4",
	"merge_queue_requires_approval_ins":  "b09209dde066e4eb54a33a239c73729be0ef5adc803ec1019f64c9bfb6858f86",
	"merge_queue_requires_approval_upd":  "e8cc96e11f9e691f3ea996bf830b441a9c383b101a29ee99f704dde6b4bd3981",
	"release_ledger_guard_ins":           "1e113ab2f6b6c1b17546f9a04d12f285352cf7f1ad639e24b659c3b277c7ce7f",
	"release_ledger_guard_upd":           "7401a7a643c30d01e5a8d1b06bd2525aa2beea5deba52e1d6255c59a3ea3c054",
	"usage_ledger_joint_invariant_guard": "671056f038bd613bd25b566e495d087769fef3d52723ebf0991c442da88c445f",
}

var post202Triggers = map[string]bool{
	"approvals_binding_guard":                true,
	"approvals_initial_guard":                true,
	"external_effects_binding_guard":         true,
	"external_effects_initial_guard":         true,
	"external_effects_joint_guard":           true,
	"release_claim_approval":                 true,
	"runs_identity_guard":                    true,
	"runs_initial_guard":                     true,
	"usage_ledger_joint_invariant_guard_ins": true,
}

// Old merges have no approval_id. Retire every matching approval rather
// than guessing which one was exercised. A new decision is then required.
func retireLegacyClaims(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `
 UPDATE approvals SET consumed_by_effect_id = 'release:' || (SELECT release_id FROM release_ledgers l WHERE l.approval_id=approvals.approval_id)
 WHERE action_scope='scm_release' AND consumed_by_effect_id IS NULL AND EXISTS
 (SELECT 1 FROM release_ledgers l WHERE l.approval_id=approvals.approval_id);
 UPDATE approvals SET consumed_by_effect_id='merge:' || approval_id
 WHERE action_scope='scm_merge' AND status='approved' AND consumed_by_effect_id IS NULL AND EXISTS
 (SELECT 1 FROM merge_queue m WHERE m.status='merged' AND m.project_id=approvals.project_id AND m.pr_ref=approvals.target_resource
 AND m.target_ref || '@' || m.head_sha=approvals.canonical_args_hash);`)
	return err
}

type canonicalSchemaObjects struct {
	tables       map[string]string
	indexes      map[string]string
	triggers     map[string]string
	indexesByTbl map[string][]string
	triggerOrder []string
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
		tables:       map[string]string{},
		indexes:      map[string]string{},
		triggers:     map[string]string{},
		indexesByTbl: map[string][]string{},
	}
	rows, err := mem.QueryContext(ctx,
		`SELECT type, name, tbl_name, COALESCE(sql, '')
		   FROM sqlite_master
		  WHERE type IN ('table', 'index', 'trigger')
		    AND name NOT LIKE 'sqlite_%'
		    AND COALESCE(sql, '') != ''
		  ORDER BY rowid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for scanned := 0; policy.CanContinueBoundedScan(scanned, policy.MaxScanRows) && rows.Next(); scanned++ {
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
			out.triggerOrder = append(out.triggerOrder, name)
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
	for policy.CanContinueBoundedScan(len(cols), policy.MaxScanRows) && rows.Next() {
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
// transaction so sqlite_master.sql matches canonical db/schema.sql byte-for-byte (#92; LeanRein.LoopGuards.bounded_scan_terminates).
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

// migrateLegacyIfKnownUnlocked upgrades known legacy SQLite DBs
// transactionally to the current Lean-governed schema and verifies kernel integrity
// INSIDE the transaction BEFORE committing (#48, #55, #71, #75, #92, #116, #117, #127; LeanRein.LoopGuards.bounded_scan_terminates).
func (s *Store) migrateLegacyIfKnownUnlocked(ctx context.Context) error {
	reg, _, trg, err := s.schemaCountsUnlocked(ctx)
	isLegacyV110 := reg == policy.LegacyV110RegularTables && trg == policy.LegacyV110Triggers
	isLegacyV120To170 := reg == policy.LegacyV120RegularTables && trg == policy.LegacyV120Triggers
	isLegacyV180To111 := reg == policy.CanonicalRegularTables && trg == policy.LegacyV180Triggers
	isLegacyV1120 := reg == policy.CanonicalRegularTables && (trg == policy.LegacyV1120Triggers || trg == policy.LegacyV1140Triggers ||
		trg == policy.LegacyV1190Triggers || trg == policy.LegacyV202Triggers || trg == policy.CanonicalTriggers)
	if err != nil || !(isLegacyV110 || isLegacyV120To170 || isLegacyV180To111 || isLegacyV1120) {
		return fmt.Errorf("unrecognized legacy schema counts (reg=%d trg=%d, expected %d/%d, %d/%d, %d/%d, %d/%d, %d/%d, %d/%d, or %d/%d)",
			reg, trg, policy.LegacyV110RegularTables, policy.LegacyV110Triggers,
			policy.LegacyV120RegularTables, policy.LegacyV120Triggers,
			policy.CanonicalRegularTables, policy.LegacyV180Triggers,
			policy.CanonicalRegularTables, policy.LegacyV1120Triggers,
			policy.CanonicalRegularTables, policy.LegacyV1140Triggers,
			policy.CanonicalRegularTables, policy.LegacyV1190Triggers,
			policy.CanonicalRegularTables, policy.LegacyV202Triggers)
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
	rows, err := s.db.QueryContext(ctx, "SELECT name, sql FROM sqlite_master WHERE type='trigger'")
	if err != nil {
		return err
	}
	existingTrgs := map[string]string{}
	var replace []string
	usage := 0
	oldPublication, previous, governance, snapshots, recent := 0, 0, 0, 0, 0
	for rows.Next() {
		var name, sqlText string
		if err := rows.Scan(&name, &sqlText); err != nil {
			rows.Close()
			return err
		}
		want, ok := canon.triggers[name]
		if !ok || (trg < policy.CanonicalTriggers && post202Triggers[name]) || trg < policy.LegacyV202Triggers && (name == "release_receipt_after_publish_ins_guard" || name == "release_ledger_after_publish_del_guard") {
			rows.Close()
			return fmt.Errorf("unexpected legacy trigger %q", name)
		}
		if sqlText != want {
			digest := fmt.Sprintf("%x", sha256.Sum256([]byte(sqlText)))
			if trg == policy.CanonicalTriggers && (snapshot225SHA[name] == digest || name == "topic_share_item_bounds_upd" && digest == snapshotUpdate220SHA) {
				recent++ // #220 and #225 used the same INSERT guard.
			} else if trg == policy.CanonicalTriggers && name == "usage_ledger_joint_invariant_guard" && digest == usageUpdateBefore255 {
				// Only this one guard changed since #236. The INSERT guard must still match.
			} else if trg == policy.CanonicalTriggers && usageBefore236[name] == digest {
				usage++
			} else if previousSnapshotSHA[name] == digest {
				snapshots++
			} else if previousGovernanceSHA[name] == digest {
				governance++
			} else if trg == policy.CanonicalTriggers {
				rows.Close()
				return fmt.Errorf("unexpected legacy trigger %q", name)
			} else if trg < policy.LegacyV202Triggers && legacyPublicationSHA[name] == digest {
				oldPublication++
			} else if legacy202SHA[name] == digest {
				previous++
			} else if trg == policy.LegacyV202Triggers || legacyTriggerSHA[digest] != name {
				rows.Close()
				return fmt.Errorf("legacy trigger %q failed integrity verification prior to migration", name)
			}
			replace = append(replace, name)
		}
		existingTrgs[name] = sqlText
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	if usage != 0 && usage != len(usageBefore236) {
		return fmt.Errorf("incomplete previous usage guards")
	}
	if recent != 0 && recent != len(snapshot225SHA) {
		return fmt.Errorf("incomplete recent snapshot guards: %d", recent)
	}
	if snapshots != 0 && snapshots != len(previousSnapshotSHA) {
		return fmt.Errorf("incomplete previous snapshot guards: %d", snapshots)
	}
	if governance != 0 && governance != len(previousGovernanceSHA) {
		return fmt.Errorf("incomplete previous governance guards: %d", governance)
	}
	if trg == policy.LegacyV202Triggers && previous != len(legacy202SHA) {
		return fmt.Errorf("incomplete v2.0.2 guards: %d", previous)
	}
	if trg < policy.LegacyV202Triggers && oldPublication != len(legacyPublicationSHA) {
		return fmt.Errorf("incomplete legacy publication guards: got %d", oldPublication)
	}

	if isLegacyV120To170 || isLegacyV180To111 || isLegacyV1120 {
		if isLegacyV120To170 && len(existingTrgs) != policy.LegacyV120Triggers {
			return fmt.Errorf("v1.2.x-v1.7.x migration requires %d verified triggers, got %d", policy.LegacyV120Triggers, len(existingTrgs))
		}
		if isLegacyV180To111 && len(existingTrgs) != policy.LegacyV180Triggers {
			return fmt.Errorf("v1.8.0-v1.11.0 migration requires %d verified triggers, got %d", policy.LegacyV180Triggers, len(existingTrgs))
		}
		if isLegacyV1120 && len(existingTrgs) != trg {
			return fmt.Errorf("expected %d verified legacy triggers, got %d", trg, len(existingTrgs))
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
		if err := checkUsageBeforeMigration(ctx, tx); err != nil {
			return err
		}
		for _, name := range replace {
			if _, err := tx.ExecContext(ctx, "DROP TRIGGER "+name); err != nil {
				return err
			}
			delete(existingTrgs, name)
		}
		for name, ddl := range canon.indexes {
			if !existingIdxs[name] {
				if _, err := tx.ExecContext(ctx, ddl); err != nil {
					return fmt.Errorf("create canonical index %s: %w", name, err)
				}
			}
		}
		if trg < policy.CanonicalTriggers {
			if err := retireLegacyClaims(ctx, tx); err != nil {
				return err
			}
		}
		// Match a fresh database when several guards reject the same write (#247).
		// Replaying only missing triggers changes their order relative to retained ones.
		for _, name := range canon.triggerOrder {
			if _, exists := existingTrgs[name]; exists {
				if _, err := tx.ExecContext(ctx, "DROP TRIGGER "+name); err != nil {
					return fmt.Errorf("drop verified trigger %s: %w", name, err)
				}
			}
			if _, err := tx.ExecContext(ctx, canon.triggers[name]); err != nil {
				return fmt.Errorf("create canonical trigger %s: %w", name, err)
			}
		}
		if _, err := tx.ExecContext(ctx, "INSERT OR REPLACE INTO schema_migrations(version, applied_at) VALUES (1121, ?)", time.Now().Unix()); err != nil {
			return err
		}
		if _, _, _, _, err := verifyKernelIntegrityOn(ctx, tx); err != nil {
			return fmt.Errorf("post-migration integrity check failed (rolled back): %w", err)
		}
		return finishSnapshotMigration(ctx, tx)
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
	if err := checkUsageBeforeMigration(ctx, tx); err != nil {
		return err
	}

	// Drop verified legacy triggers before rebuilding tables, then replay in schema order.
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
	if err := retireLegacyClaims(ctx, tx); err != nil {
		return err
	}
	for _, name := range canon.triggerOrder {
		if _, err := tx.ExecContext(ctx, canon.triggers[name]); err != nil {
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
	return finishSnapshotMigration(ctx, tx)
}

// Check before any DDL in the migration transaction. Never rewrite balances.
func checkUsageBeforeMigration(ctx context.Context, tx *sql.Tx) error {
	var invalid bool
	if err := tx.QueryRowContext(ctx, invalidUsage).Scan(&invalid); err != nil {
		return err
	}
	if invalid {
		return fmt.Errorf("invalid usage_ledger settlement: review amounts before migration")
	}
	return nil
}

// Run after kernel verification, inside the same transaction. The normal AFTER
// UPDATE trigger removes text that an older schema let back into the FTS index.
func finishSnapshotMigration(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `UPDATE topic_share_items SET excerpt_text='[deleted_by_author]', artifact_id=NULL
        WHERE scrubbed_tombstone=1 AND (excerpt_text <> '[deleted_by_author]' OR artifact_id IS NOT NULL)`); err != nil {
		return fmt.Errorf("repair snapshot tombstones: %w", err)
	}
	return tx.Commit()
}
