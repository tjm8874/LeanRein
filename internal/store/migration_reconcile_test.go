package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Keep one digest per physical occurrence, sorted independently of scan order.
// typeof distinguishes integer 1 from real 1.0. Read text as bytes so even a
// malformed UTF-8 sequence cannot turn into a JSON replacement character.
func fingerprints258(t *testing.T, db *sql.DB, table string) []string {
	t.Helper()
	quote := func(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }
	names := migrationRows247(t, db, "SELECT name FROM pragma_table_info("+quote(table)+") ORDER BY cid")
	var fields []string
	for _, name := range names {
		col := quote(name)
		fields = append(fields, "typeof("+col+")", "CASE typeof("+col+") WHEN 'text' THEN hex("+col+") WHEN 'blob' THEN hex("+col+") ELSE "+col+" END")
	}
	rows, err := db.Query("SELECT " + strings.Join(fields, ",") + " FROM " + quote(table))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var result []string
	values := make([]any, len(fields))
	ptrs := make([]any, len(values))
	for i := range values {
		ptrs[i] = &values[i]
	}
	for rows.Next() {
		if err = rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(values)
		if err != nil {
			t.Fatal(err)
		}
		result = append(result, fmt.Sprintf("%x", sha256.Sum256(data)))
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	slices.Sort(result)
	return result
}

func TestMigration258(t *testing.T) {
	path := filepath.Join(t.TempDir(), "before.db")
	old := boundaryStore(t, path)
	db := old.DB()
	ddl, err := os.ReadFile("../../tests/usage_before_255.sql")
	if err != nil {
		t.Fatal(err)
	}
	mustExecBoundary(t, db, string(ddl))
	seed247(t, db)
	// The only intentional data change on this upgrade is the version ledger.
	tables := migrationRows247(t, db, `SELECT name FROM pragma_table_list WHERE schema='main'
        AND type='table' AND name NOT LIKE 'sqlite_%' AND name!='schema_migrations' ORDER BY name`)
	before := map[string][]string{}
	for _, table := range tables {
		before[table] = fingerprints258(t, db, table)
	}
	if len(before["usage_ledger"]) != 3 {
		t.Fatal("missing seeded ledger")
	}
	if err = old.Close(); err != nil {
		t.Fatal(err)
	}
	current, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer current.Close()
	db = current.DB()
	for _, table := range tables {
		if !slices.Equal(before[table], fingerprints258(t, db, table)) {
			t.Fatal("migration changed rows in", table)
		}
	}
	if _, err = db.Exec("UPDATE usage_ledger SET reserved_micro_usd=1,settled_micro_usd=1 WHERE reservation_id='unknown'"); err == nil {
		t.Fatal("missing new guard")
	}
	t.Logf("%d application tables agree", len(tables))
	mustExecBoundary(t, db, "CREATE TEMP TABLE sample(v)")
	for _, pair := range [][2]string{{"NULL", "0"}, {"NULL", "''"}, {"1", "1.0"}, {"9007199254740993", "9007199254740993.0"}, {"'x '", "'x'"}, {"'x'", "x'78'"}} {
		mustExecBoundary(t, db, "DELETE FROM sample; INSERT INTO sample VALUES ("+pair[0]+")")
		want := fingerprints258(t, db, "sample")
		mustExecBoundary(t, db, "UPDATE sample SET v="+pair[1])
		if slices.Equal(want, fingerprints258(t, db, "sample")) {
			t.Fatal("missed type or value change", pair)
		}
		single := fingerprints258(t, db, "sample")
		mustExecBoundary(t, db, "INSERT INTO sample SELECT * FROM sample")
		if slices.Equal(single, fingerprints258(t, db, "sample")) {
			t.Fatal("missed duplicate")
		}
	}
}

func TestSettlementPlan247(t *testing.T) {
	db := boundaryStore(t, ":memory:").DB()
	rows, err := db.Query("EXPLAIN QUERY PLAN "+settlementLookup, "held", "e")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan string
	for rows.Next() {
		var a, b, c int
		var detail string
		if err := rows.Scan(&a, &b, &c, &detail); err != nil {
			t.Fatal(err)
		}
		plan += detail + "\n"
	}
	if rows.Err() != nil || !strings.Contains(plan, "SEARCH external_effects USING INDEX idx_effect_reservation") {
		t.Fatal(plan, rows.Err())
	}
}
