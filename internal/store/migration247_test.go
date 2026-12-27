package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// #247: compare logical schema and observable outcomes. Root pages, timestamps
// and migration history intentionally differ between the two construction paths.
func migrationRows247(t *testing.T, db *sql.DB, query string) []string {
	t.Helper()
	rows, err := db.Query(query)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var result []string
	for rows.Next() {
		var row string
		if err := rows.Scan(&row); err != nil {
			t.Fatal(err)
		}
		result = append(result, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return result
}

func seed247(t *testing.T, db *sql.DB) {
	t.Helper()
	mustExecBoundary(t, db, usageInsert, "paid", "settled", 7, 3)
	mustExecBoundary(t, db, usageInsert, "pending", "reserved", 5, 0)
	mustExecBoundary(t, db, usageInsert, "unknown", "settled_uncancelable_unknown", 9, 9)
}

func workload247(t *testing.T, path string) []string {
	t.Helper()
	s := boundaryStore(t, path)
	db := s.DB()
	const schema = "SELECT json_array(type,name,tbl_name,sql) FROM sqlite_schema ORDER BY type,name"
	const ledger = "SELECT json_array(reservation_id,run_id,state,reserved_micro_usd,settled_micro_usd) FROM usage_ledger ORDER BY reservation_id"
	const totals = "SELECT json_array(state,count(*),sum(reserved_micro_usd),sum(settled_micro_usd)) FROM usage_ledger GROUP BY state ORDER BY state"
	result := migrationRows247(t, db, schema)
	// The integrity digest sorts names and cannot detect a change in creation order.
	result = append(result, migrationRows247(t, db, "SELECT name FROM sqlite_schema WHERE type='trigger' ORDER BY rowid")...)
	result = append(result, migrationRows247(t, db, ledger)...)
	reject := func(reason, q string, args ...any) {
		t.Helper()
		_, err := db.Exec(q, args...)
		if err == nil || !strings.Contains(err.Error(), reason) {
			t.Fatalf("expected %q from %s, got %v", reason, q, err)
		}
		result = append(result, err.Error())
	}
	const invariant = "usage_ledger joint invariant"
	reject(invariant, usageInsert, "over", "settled", 1, 2)
	reject(invariant, usageInsert, "fraction", "settled", 2, 0.5)
	reject(invariant, "UPDATE usage_ledger SET settled_micro_usd=8 WHERE reservation_id='unknown'")
	mustExecBoundary(t, db, `INSERT INTO external_effects(effect_id,project_id,run_id_audit,session_id_audit,
        target_kind,target_ref,effect_idempotency_key,canonical_req_sha256,external_receipt_id,status,updated_at)
        VALUES ('e','default','r','sess-default','scm_merge','main','ik','sha','res:pending','prepared',1)`)
	mustExecBoundary(t, db, "UPDATE external_effects SET status='confirmed' WHERE effect_id='e'")
	reject(invariant, "UPDATE usage_ledger SET state='refunded' WHERE reservation_id='pending'")
	mustExecBoundary(t, db, "UPDATE usage_ledger SET state='settled',settled_micro_usd=5 WHERE reservation_id='pending'")
	mustExecBoundary(t, db, usageInsert, "refund", "refunded", 2, 0)
	reject("external_effects joint invariant", "UPDATE external_effects SET external_receipt_id='res:refund' WHERE effect_id='e'")
	mustExecBoundary(t, db, "SAVEPOINT probe")
	mustExecBoundary(t, db, usageInsert, "temporary", "reserved", 2, 0)
	mustExecBoundary(t, db, "ROLLBACK TO probe; RELEASE probe")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	db = reopened.DB()
	if bad := migrationRows247(t, db, "SELECT \"table\" FROM pragma_foreign_key_check"); len(bad) > 0 {
		t.Fatal(bad)
	}
	result = append(result, migrationRows247(t, db, ledger)...)
	result = append(result, migrationRows247(t, db, totals)...)
	return append(result, migrationRows247(t, db, "SELECT json_array(status,external_receipt_id) FROM external_effects ORDER BY effect_id")...)
}

func TestMigration247(t *testing.T) {
	fresh := filepath.Join(t.TempDir(), "current.db")
	s, err := Open(fresh)
	if err != nil {
		t.Fatal(err)
	}
	seed247(t, s.DB())
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	want := workload247(t, fresh)
	versions := map[string]int{"v1.1.0": 95, "v1.2.0": 120, "v1.3.2": 121, "v1.4.0": 140, "v1.7.0": 150, "v1.8.0": 180, "v2.0.2": 95}
	fixtures, err := filepath.Glob("../../tests/golden_schemas/*.sql")
	if err != nil || len(fixtures) != len(versions) {
		t.Fatalf("check golden versions: %v %v", fixtures, err)
	}
	for _, file := range fixtures {
		name := strings.TrimSuffix(filepath.Base(file), ".sql")
		t.Run(name, func(t *testing.T) {
			ddl, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "migrated.db")
			version, ok := versions[name]
			if !ok {
				t.Fatalf("missing version for %s", name)
			}
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			mustExecBoundary(t, db, string(ddl))
			mustExecBoundary(t, db, "INSERT INTO schema_migrations VALUES (?,1)", version)
			seed247(t, db)
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			got := workload247(t, path)
			if !slices.Equal(got, want) {
				for i := range min(len(got), len(want)) {
					if got[i] != want[i] {
						t.Fatalf("migration drift at %d: %.160s vs %.160s", i, got[i], want[i])
					}
				}
				t.Fatalf("migration records: %d vs %d", len(got), len(want))
			}
			t.Logf("%d records agree", len(got))
		})
	}
}
