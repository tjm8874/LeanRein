package api

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// LeanRein.ViewSerializabilitySpec.exact_view
// LeanRein.ViewSerializabilitySpec.split_read
func TestViews260(t *testing.T) {
	const bin = "../../spec/.lake/build/bin/leanrein-oracle"
	if _, err := os.Stat(bin); os.IsNotExist(err) && os.Getenv("LEANREIN_REQUIRE_ORACLE") != "1" {
		t.Skip("build Lean oracle for parity")
	}
	out, err := exec.Command(bin, "views").Output()
	rows := strings.Fields(string(out))
	if err != nil || len(rows) != 8 {
		t.Fatal(err, rows)
	}
	db := newAPITestRig(t).st.DB()
	execSQL := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	execSQL("CREATE TEMP TABLE observed(a INTEGER,b INTEGER,w INTEGER)")
	for _, row := range rows {
		var a, b, w int
		var expected bool
		if _, err := fmt.Sscan(strings.ReplaceAll(row, "|", " "), &a, &b, &w, &expected); err != nil {
			t.Fatal(err)
		}
		// Replay both serial orders, retaining the identity of the writer.
		serial := false
		for _, order := range [][2]int{{1, 2}, {2, 1}} {
			version := 0
			var read [3]int
			for _, id := range order {
				read[id] = version
				version = id
			}
			serial = serial || (a == read[1] && b == read[2] && w == version)
		}
		if serial != expected {
			t.Fatal(row)
		}
		execSQL("INSERT INTO observed VALUES(?,?,?)", a, b, w)
	}
	// The same set of observations must survive each SQLite materialization.
	const src = "SELECT a,b,w FROM observed"
	const query = "SELECT a,b,w,typeof(a),typeof(b),typeof(w) FROM v ORDER BY a,b,w"
	read := func(q string) string {
		t.Helper()
		r, err := db.Query(q)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		var result strings.Builder
		for r.Next() {
			var a, b, w int
			var x, y, z string
			if err := r.Scan(&a, &b, &w, &x, &y, &z); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintln(&result, a, b, w, x, y, z)
		}
		if err := r.Err(); err != nil {
			t.Fatal(err)
		}
		return result.String()
	}
	want := read("WITH v AS (" + src + ") " + query)
	execSQL("CREATE TEMP VIEW v AS " + src)
	if read(query) != want {
		t.Fatal("view drift")
	}
	execSQL("DROP VIEW v; CREATE TEMP TABLE v AS " + src)
	if read(query) != want {
		t.Fatal("table drift")
	}
	execSQL("DROP TABLE v; CREATE TEMP TABLE v(a TEXT,b INTEGER,w INTEGER); INSERT INTO v " + src)
	if read(query) == want {
		t.Fatal("missed affinity change")
	}
}
