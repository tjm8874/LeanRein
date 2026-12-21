package store_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/tjm8874/LeanRein/internal/session"
	"github.com/tjm8874/LeanRein/internal/store"
)

// Measure separation on both sides. Two matching answers on identical branches
// contribute zero. Each negative case must reach the intended guard.
func TestSiblingPairs237(t *testing.T) {
	const bin = "../../spec/.lake/build/bin/leanrein-oracle"
	if _, err := os.Stat(bin); os.IsNotExist(err) && os.Getenv("LEANREIN_REQUIRE_ORACLE") != "1" {
		t.Skip("build Lean oracle for parity")
	}
	oracle := func(mode, input string) []string {
		cmd := exec.Command(bin, mode)
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(mode, err)
		}
		return strings.Fields(string(out))
	}
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err = st.BootstrapProject(ctx, store.BootstrapParams{ProjectID: "p"}); err != nil {
		t.Fatal(err)
	}
	db := st.DB()
	must := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	var pairs, hits int
	score := func(name string, lean, actual []string) {
		t.Helper()
		pairs++
		if len(lean) != 2 || len(actual) != 2 || lean[0] != actual[0] || lean[1] != actual[1] {
			t.Fatalf("%s Lean=%v SQLite=%v", name, lean, actual)
		}
		if lean[0] != lean[1] && actual[0] != actual[1] {
			hits++
		}
	}
	must("INSERT INTO sessions(id,project_id,owner_principal_id,parent_session_id,forked_at_event_id,title,created_at,updated_at) VALUES ('','p','human:owner',NULL,NULL,'parent',1,1),('c','p','human:owner',NULL,1,'child',1,1)")
	must("INSERT INTO events(event_id,session_id,kind,taint_class,parts_json,created_at) VALUES (1,'','user_msg','external','[]',1),(2,'','user_msg','none','[]',2)")
	var actual []string
	for _, parent := range []any{nil, ""} {
		must("UPDATE sessions SET parent_session_id=? WHERE id='c'", parent)
		rank := map[string]string{"none": "0", "repo_pinned": "1", "external": "2"}
		actual = append(actual, rank[session.MaxVisibleSessionTaint(ctx, st, "c")])
	}
	score("parent", oracle("rel-fork-batch", `{"leaf":"c","sessions":[["",null,null],["c",null,1]],"events":[[1,"","external"]]}
{"leaf":"c","sessions":[["",null,null],["c","",1]],"events":[[1,"","external"]]}
`), actual)
	must("INSERT INTO topic_shares(share_id,project_id,source_session_id,target_session_id,shared_by,frozen_max_event_id,created_at) VALUES('sh','p','','c','human:owner',1,1)")
	actual = nil
	var input strings.Builder
	for id := 1; id <= 2; id++ {
		fmt.Fprintf(&input, `{"project":"p","target":"p","snap":"p","session":"","source":"","limit":1,"found":true,"id":%d}`+"\n", id)
		_, err = db.Exec("INSERT INTO topic_share_items VALUES (?,'sh','p',?,'privateexcerpt',NULL,0)", id, id)
		if err != nil && !strings.Contains(err.Error(), "topic_share_item") {
			t.Fatal(err)
		}
		actual = append(actual, fmt.Sprint(err == nil))
	}
	score("share", oracle("snapshot-batch", input.String()), actual)
	for i, want := range []int{1, 0} {
		if i == 1 {
			must("UPDATE topic_share_items SET excerpt_text='[deleted_by_author]',scrubbed_tombstone=1")
		}
		var indexed int
		if err = db.QueryRow("SELECT count(*) FROM topic_share_items_fts WHERE topic_share_items_fts MATCH 'privateexcerpt'").Scan(&indexed); err != nil || indexed != want {
			t.Fatal(indexed, err)
		}
	}
	// Use the valid and invalid endpoint of each state/cap group. Compare
	// statement outcome and durable writes independently across ABORT.
	vectors := oracle("usage-vectors", "")
	if len(vectors) != 48 {
		t.Fatal("incomplete ledger matrix")
	}
	for i := 0; i < len(vectors); i += 4 {
		var lean, accepted, persisted []string
		for _, row := range vectors[i : i+4] {
			v := strings.Split(row, "|")
			if len(lean) != 0 && v[3] == lean[0] {
				continue
			}
			lean = append(lean, v[3])
			tx, err := db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec("UPDATE sessions SET title='kept' WHERE id='c'"); err != nil {
				t.Fatal(err)
			}
			_, err = tx.Exec("INSERT INTO usage_ledger(reservation_id,run_id_audit,accounting_day_utc,pricing_version,endpoint_id,model,created_at,state,reserved_micro_usd,settled_micro_usd) VALUES (?,'a','2026-12-21','v','e','m',0,?,?,?)", row, v[0], v[1], v[2])
			if err != nil && !strings.Contains(err.Error(), "joint invariant") {
				t.Fatal(row, err)
			}
			accepted = append(accepted, fmt.Sprint(err == nil))
			if err = tx.Commit(); err != nil {
				t.Fatal(err)
			}
			var kept, stored bool
			if err = db.QueryRow("SELECT title='kept',EXISTS(SELECT 1 FROM usage_ledger WHERE reservation_id=?) FROM sessions WHERE id='c'", row).Scan(&kept, &stored); err != nil || !kept {
				t.Fatal(err, kept)
			}
			persisted = append(persisted, fmt.Sprint(stored))
			must("UPDATE sessions SET title='reset' WHERE id='c'")
			if len(lean) == 2 {
				break
			}
		}
		score("amount", lean, accepted)
		score("statement abort", lean, persisted)
	}
	t.Logf("Lean/SQLite separated pairs %d/%d", hits, pairs)
	if hits != 26 || pairs != 26 {
		t.Fatal("non-separating SQL profile")
	}
}
