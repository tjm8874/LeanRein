package session

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/tjm8874/LeanRein/internal/policy"
	"github.com/tjm8874/LeanRein/internal/store"
)

func TestSnapshot220(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{"p", "q"} {
		must(st.BootstrapProject(ctx, store.BootstrapParams{ProjectID: p}))
	}
	src, dst := "sess-p", "fork"
	appendTo := func(project, id string) int64 {
		eid, _, err := AppendEvent(ctx, st, project, id, "", "user_msg", "text", "owner", 1)
		must(err)
		return eid
	}
	first := appendTo("p", src)
	limit := appendTo("p", src)
	must(ForkSession(ctx, st, src, dst, "title", limit))
	later := appendTo("p", src)
	other := appendTo("p", dst)
	foreign := appendTo("q", "sess-q")
	must(CreateFrozenShare(ctx, st, "base", "p", src, dst, "human:owner", limit, []int64{first}))
	db := st.DB()
	var in bytes.Buffer
	var expected []string
	for _, e := range []struct {
		id             int64
		project, owner string
	}{{first, "p", src}, {limit, "p", src}, {later, "p", src}, {other, "p", dst}, {foreign, "q", "sess-q"}, {foreign + 1, "", ""}} {
		for _, cap := range []int64{limit, foreign + 1} {
			want := e.owner == src && e.id <= cap
			expected = append(expected, strconv.FormatBool(want))
			must(json.NewEncoder(&in).Encode(map[string]any{"found": e.owner != "", "session": e.owner, "project": e.project, "id": e.id, "target": "p", "snap": "p", "source": src, "limit": cap}))
			if policy.ValidSnapshotEvent(e.owner != "", e.project == "p", e.owner == src, policy.IsEventVisibleInFork(int(e.id), int(cap))) != want {
				t.Fatalf("SNAPSHOT_MISMATCH event=%d cap=%d", e.id, cap)
			}
			key := fmt.Sprintf("share-%d-%d", e.id, cap)
			err := CreateFrozenShare(ctx, st, key, "p", src, dst, "human:owner", cap, []int64{first, e.id})
			if (err == nil) != want || (!want && !strings.Contains(err.Error(), "outside source session")) {
				t.Fatalf("SNAPSHOT_MISMATCH %s: %v", key, err)
			}
			var present bool
			must(db.QueryRow("SELECT EXISTS(SELECT 1 FROM topic_shares WHERE share_id=?)", key).Scan(&present))
			if present != want {
				t.Fatal("partial share persisted")
			}
			_, err = db.Exec("UPDATE topic_shares SET frozen_max_event_id=? WHERE share_id='base'", cap)
			must(err)
			for _, sql := range []string{"INSERT INTO topic_share_items(share_id,project_id,source_event_id,excerpt_text) VALUES('base','p',?,'text')", "UPDATE topic_share_items SET source_event_id=? WHERE item_id=1"} {
				_, err = db.Exec(sql, e.id)
				if (err == nil) != want || (!want && !strings.Contains(err.Error(), "topic_share_item")) {
					t.Fatalf("%s %s: %v", key, sql, err)
				}
			}
		}
	}
	// At equality a strict bound rejects a legal event. Omitting ownership admits a sibling.
	for _, name := range []string{"topic_share_item_bounds_ins", "topic_share_item_bounds_upd"} {
		var ddl string
		must(db.QueryRow("SELECT sql FROM sqlite_master WHERE name=?", name).Scan(&ddl))
		for _, mut := range []struct {
			from, to string
			id       int64
			allow    bool
		}{
			{"e.session_id = ts.source_session_id", "1", other, true},
			{"e.event_id <= ts.frozen_max_event_id", "e.event_id < ts.frozen_max_event_id", limit, false},
		} {
			tx, err := db.Begin()
			must(err)
			_, err = tx.Exec("DROP TRIGGER " + name)
			must(err)
			_, err = tx.Exec(strings.Replace(ddl, mut.from, mut.to, 1))
			must(err)
			_, err = tx.Exec("UPDATE topic_shares SET frozen_max_event_id=? WHERE share_id='base'", other)
			must(err)
			if !mut.allow {
				_, err = tx.Exec("UPDATE topic_shares SET frozen_max_event_id=? WHERE share_id='base'", limit)
				must(err)
			}
			sql := "UPDATE topic_share_items SET source_event_id=? WHERE item_id=1"
			if strings.HasSuffix(name, "ins") {
				sql = "INSERT INTO topic_share_items(share_id,project_id,source_event_id,excerpt_text) VALUES('base','p',?,'text')"
			}
			_, err = tx.Exec(sql, mut.id)
			if (err == nil) != mut.allow || (!mut.allow && !strings.Contains(err.Error(), "topic_share_item")) {
				t.Fatalf("surviving %s %s: %v", name, mut.from, err)
			}
			must(tx.Rollback())
		}
	}
	const oracle = "../../spec/.lake/build/bin/leanrein-oracle"
	if _, err := os.Stat(oracle); os.IsNotExist(err) && os.Getenv("LEANREIN_REQUIRE_ORACLE") == "" {
		t.Skip("build Lean oracle for parity")
	}
	cmd := exec.Command(oracle, "snapshot-batch")
	cmd.Stdin = &in
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != strings.Join(expected, "\n") {
		t.Fatalf("snapshot oracle %v: %s", err, out)
	}
	t.Log("12 Lean/Go/SQLite INSERT+UPDATE cases and 4 SQL mutations passed")
}
