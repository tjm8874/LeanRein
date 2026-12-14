package api

import (
	"net/http"
	"strings"
	"testing"
)

func TestStatementAbortHTTP(t *testing.T) {
	rig := newAPITestRig(t)
	db := rig.st.DB()
	for _, id := range []string{"outer", "blocked", "allowed"} {
		if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/chains", map[string]any{"chain_id": id}, nil); c != http.StatusCreated {
			t.Fatalf("create %s: %d", id, c)
		}
	}
	if _, err := db.Exec(`UPDATE collab_chains SET stage='completed' WHERE chain_id='blocked';
		CREATE TEMP TRIGGER cascade_http AFTER UPDATE OF stage ON main.collab_chains
		WHEN NEW.chain_id='outer' BEGIN
		  UPDATE collab_chains SET stage=NEW.stage WHERE chain_id='blocked';
		END`); err != nil {
		t.Fatal(err)
	}
	advance := func() (int, map[string]any) {
		c, body, _ := rig.callJSON(http.MethodPost, "/api/v1/chains/outer/advance",
			map[string]any{"next_stage": "drafting", "reserve_micro_usd": 10}, nil)
		return c, body
	}
	check := func(stage string, hops, reserved int) {
		t.Helper()
		var outer, blocked, allowed string
		var h, n int
		err := db.QueryRow(`SELECT stage,hop_count,reserved_micro_usd,
			(SELECT stage FROM collab_chains WHERE chain_id='blocked'),
			(SELECT stage FROM collab_chains WHERE chain_id='allowed')
			FROM collab_chains WHERE chain_id='outer'`).Scan(&outer, &h, &n, &blocked, &allowed)
		if err != nil || outer != stage || h != hops || n != reserved || blocked != "completed" || allowed != stage {
			t.Fatalf("outer=%s hops=%d reserved=%d blocked=%s allowed=%s: %v", outer, h, n, blocked, allowed, err)
		}
	}
	// LeanRein.StatementAbort.rejected_restores_statement
	const reason = "collab_chains.stage illegal FSM transition"
	c, body := advance()
	msg, _ := body["error"].(string)
	if c != http.StatusConflict || !strings.Contains(msg, reason) {
		t.Fatalf("expected a nested rejection: %d %v", c, body)
	}
	check("scouting", 0, 0)
	// LeanRein.StatementAbort.rejected_can_continue. The HTTP handler rolls
	// back on errors, so observe continuation inside one explicit transaction.
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec("UPDATE collab_chains SET stage='drafting' WHERE chain_id='outer'"); err == nil || !strings.Contains(err.Error(), reason) {
		t.Fatalf("nested rejection: %v", err)
	}
	if _, err := tx.Exec(`DROP TRIGGER cascade_http;
		CREATE TEMP TRIGGER cascade_http AFTER UPDATE OF stage ON main.collab_chains
		WHEN NEW.chain_id='outer' BEGIN
		  UPDATE collab_chains SET stage=NEW.stage WHERE chain_id='allowed';
		END`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	check("scouting", 0, 0)
	// LeanRein.StatementAbort.allowed_writes_both
	if c, body := advance(); c != http.StatusOK {
		t.Fatalf("permitted cascade: %d %v", c, body)
	}
	check("drafting", 1, 10)
}
