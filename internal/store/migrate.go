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

// Pin exact sqlite_master.sql bytes by trigger name. Only these previous definitions
// may be replaced. Every migration still verifies the entire kernel before commit.
var legacyTriggerSHA = map[string]string{
	"73a0cf8ec957aae54d5aa59f50dea335aaae0074dbae5487aa97c4264230c07c": "peer_dispatch_egress_guard_ins",                    // v1.1.0
	"bd199194d30d7aaa381d6e6321755a3e06e83e3f459ba2d9ebcdaa457518278f": "peer_dispatch_egress_guard_upd",                    // v1.1.0
	"5e45d632a02f9b84a7c8b9c627bae5d03d94e869126ea29985067ad66a2d4e0f": "external_effects_consume_approval",                 // v1.2.0
	"a8f172876b2a5febe157d1256c3225738ab6cbb03c788f7c418afb7999e72784": "external_effects_consume_approval",                 // v1.3.2
	"6d6cd8d39388a81d861df10c0fc611e9730f45d0ade655a0e1d1f080bd10f050": "external_effects_consume_approval",                 // v1.4.0
	"bd2ec6701f0d59a4d654e825560a36366ac1feeebfb69d8cfd3450d2e16d168b": "peer_dispatch_egress_guard_upd",                    // v1.19.0
	"6d4577106e794b08ef06985dd425dbfa02d82d8686034786a2177d5de2d6c4f9": "approvals_human_role_guard_ins",                    // v1.19.0
	"f0e4f2d876213ffa03d3614f9cbac58cf5c25dff495c9a9b1fac7e813e4ce329": "approvals_human_role_guard_upd",                    // v1.19.0
	"eb518fd58d050ed9284c8cad32a218744a81e74a68ef636b87fccb8a300185bf": "paired_device_guard_ins",                           // v1.19.0
	"23372f546784b2a73272acfbf5ff6b66a410d8a9d3cffac34e6c6bc48d0100dd": "paired_device_guard_upd",                           // v1.19.0
	"608901be5cf87a79fcba97ea642d1d9e703382569385ab70e187146252570ec0": "owner_playbook_guard_ins",                          // v1.19.0
	"442acc09a969068fd07d8ae5acabd5929615e0fef2262c908c1fb5d478498b62": "owner_playbook_guard_upd",                          // v1.19.0
	"bcf581695ad812436ad2b333f756aaff48fe389e88a50c61793d7244cd6c1819": "merge_policy_owner_only_ins",                       // v1.19.0
	"b5a63387884656ba907f9cad653433750d05b47c38a447db0be25e42220edb2b": "merge_policy_owner_only_upd",                       // v1.19.0
	"cbbc92b759c4fe0ea41b1f82897dbbb57463f72a585f0db1c13797be37eaa76c": "owner_change_revokes_merge_policies",               // v1.19.0
	"cafb7b32499afa8cc9dbc6b17cd0f1789f4cf7633ca3284d74d442d39835f84d": "space_member_guard_ins",                            // v1.19.0
	"a20f76e306e588d8902252269c96214120627ff1a6c84949492ea3fcfd406fe0": "space_member_guard_upd",                            // v1.19.0
	"9625f273acd8227bf318f51217974983af172b936632646b342af7f87d6e033e": "revoke_cascades_space_members",                     // v1.19.0
	"bf7793bf1c8d710c22b6371ec7a9542547f030b5602cdd69e09afca8ccd29cba": "external_effects_consume_approval",                 // v1.19.0
	"0abd22659caff7d6b2b333e57beec05dd33d88f4e050043e94f16f635fd18e41": "project_egress_downgrade_evicts_external",          // v1.19.0
	"2cf9b73577f06543ab639a24b621765022d44aabf8968b60ea417cbbc2d880d4": "consent_revocation_cancels_prepared_peer_dispatch", // v1.19.0
}

// #199. All four old definitions must be present together. A current DB with
// two missing guards must not be mistaken for a valid 59-trigger database.
var legacyPublicationSHA = map[string]string{
	"release_ledger_guard_ins":                "6f092d5cdc8f8cb136d65007ad0046b9b34ef9d2161c0debc9beafa06d9993f4",
	"release_ledger_guard_upd":                "8c7bf54b091e714715cd0257b960806338d77064665f4e6b447a96c1d5bb4dec",
	"release_receipt_after_publish_guard":     "857ad4fdcfadfe866ef6bb4222559c9cf1a40f3e2ab49980b802fcaf04ceca0d",
	"release_receipt_after_publish_del_guard": "2b141b606bae86ac6e6d380ca3165ab745d0196d448a181718d544be46940b69",
}

// #216: only the exact previous governance DDL is eligible for replacement.
var previousGovernanceSHA = map[string]string{
	"ai_peer_requires_connector_ins": "1a726babc2537cb5a68db522595b9542c4fc36c70b97a88191ad3824927ef5c8",
	"ai_peer_requires_connector_upd": "5a2d0cd9759a770cbf3d4e17bf000b8b525eae4565106c4533433b3e771b5b55",
	"acp_owner_must_be_human_ins":    "7976148f227940ff73d267c918bad93f2d2f944fdacb28be0bbab39cad0d38f5",
	"acp_owner_must_be_human_upd":    "7c82abdea578090e7ad6cad35cf16f1508be5eb2c70d41f9d267d8af361c8c8f",
	"ai_peer_no_admin_ins":           "08ae15c881c49e1401add4d74709d610c25c4fe7621f7c6afe5e1161b80a079a",
	"ai_peer_no_admin_upd":           "127bf9bdd957640f23abb0a216b718a6682773fa554ab75dae80f13d52edc939",
	"project_last_owner_guard_upd":   "6ad7e61ae95a83cd86ec696cb2d3cd947d59b236f4bf08ffe5edc8645862997f",
	"project_last_owner_guard_del":   "8642650b6db6c656abf1f2e2ef41c0c0e39a5ee641eaa54cc4d8ed8433749f05",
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
	oldPublication, previous, governance := 0, 0, 0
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
			if previousGovernanceSHA[name] == digest {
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
	if err := retireLegacyClaims(ctx, tx); err != nil {
		return err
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
