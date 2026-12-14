package store

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	leanrein "github.com/tjm8874/LeanRein"
	"github.com/tjm8874/LeanRein/internal/policy"
)

type cascadeResult struct {
	Rejected                          bool
	Outer, Inner                      string
	Earlier, Active, Later, Committed bool
}

// #198: these expectations come from the Lean transition relation and
// transaction model. Only the two mutation controls inspect trigger text.
func TestStatementAbort(t *testing.T) {
	var oracle struct {
		Rows []struct {
			Mode, Start string
			cascadeResult
		} `json:"statement_abort_vectors"`
	}
	if err := json.Unmarshal(leanrein.OracleVectorsJSON, &oracle); err != nil || len(oracle.Rows) != 10 {
		t.Fatalf("Lean cascade vectors: %d, %v", len(oracle.Rows), err)
	}
	seen := map[string]cascadeResult{}
	for _, row := range oracle.Rows {
		key := row.Mode + "/" + row.Start
		if _, duplicate := seen[key]; duplicate {
			t.Fatal("duplicate vector", key)
		}
		seen[key] = row.cascadeResult
		t.Run(key, func(t *testing.T) {
			got := runCascade(t, row.Mode, row.Start)
			if got != row.cascadeResult {
				t.Fatalf("SQLite %+v, Lean %+v", got, row.cascadeResult)
			}
			if got.Rejected == policy.CanTransitionCollabChainStage(row.Start, "drafting") {
				t.Fatal("Go policy and SQLite rejection disagree")
			}
		})
	}
	original, fail, rollback := seen["ABORT/completed"], seen["FAIL/completed"], seen["ROLLBACK/completed"]
	if !original.Rejected || !fail.Rejected || !rollback.Rejected || original.Outer == fail.Outer ||
		!fail.Earlier || !fail.Committed || original.Outer != rollback.Outer || rollback.Earlier || rollback.Active || rollback.Committed {
		t.Fatal("FAIL must retain the outer write, ROLLBACK must lose the earlier marker and the transaction")
	}
	if !original.Active || !original.Earlier || !original.Later || !original.Committed || original.Outer != "scouting" ||
		original.Inner != "completed" || seen["ABORT/scouting"].Outer != "drafting" || seen["ABORT/scouting"].Inner != "drafting" {
		t.Fatal("missing rejection or permitted control")
	}
}

func runCascade(t *testing.T, mode, start string) cascadeResult {
	t.Helper()
	ctx := context.Background()
	st, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.BootstrapProject(ctx, BootstrapParams{ProjectID: "p198", ProjectName: "P198", RootPath: t.TempDir(),
		OwnerID: "human:owner", InferenceEgress: "cloud_allowed", ChannelEgress: "standard"}); err != nil {
		t.Fatal(err)
	}
	// Pin one connection, including after an implicit transaction rollback.
	conn, err := st.DB().Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := conn.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	const reason = "collab_chains.stage illegal FSM transition"
	switch mode {
	case "ABORT": // Use the generated schema unchanged.
	case "FAIL", "ROLLBACK":
		var ddl string
		err := conn.QueryRowContext(ctx, "SELECT sql FROM sqlite_schema WHERE type='trigger' AND name='collab_chains_stage_fsm_guard'").Scan(&ddl)
		if err != nil || strings.Count(ddl, "RAISE(ABORT,") != 1 {
			t.Fatalf("unexpected trigger: %v", err)
		}
		exec("DROP TRIGGER collab_chains_stage_fsm_guard")
		exec(strings.Replace(ddl, "RAISE(ABORT,", "RAISE("+mode+",", 1))
	default:
		t.Fatal("unknown mutation", mode)
	}
	exec(`INSERT INTO collab_chains(chain_id,session_id,project_id,stage,lead_model_family,created_at,updated_at)
        VALUES('outer','sess-p198','p198','scouting','human',1,1),('inner','sess-p198','p198',?,'human',1,1)`, start)
	exec(`CREATE TEMP TABLE markers(id TEXT PRIMARY KEY);
        CREATE TEMP TRIGGER cascade_stage AFTER UPDATE OF stage ON main.collab_chains
        WHEN NEW.chain_id='outer' BEGIN
          UPDATE collab_chains SET stage=NEW.stage WHERE chain_id='inner';
        END`)
	exec("BEGIN IMMEDIATE")
	exec("INSERT INTO markers VALUES ('earlier')")
	exec("SAVEPOINT before_update")
	_, err = conn.ExecContext(ctx, "UPDATE collab_chains SET stage='drafting' WHERE chain_id='outer'")
	if err != nil && !strings.Contains(err.Error(), reason) {
		t.Fatalf("wrong rejection: %v", err)
	}
	got := cascadeResult{Rejected: err != nil}
	state := func() (first, second string, earlier, later bool) {
		t.Helper()
		if err := conn.QueryRowContext(ctx, `SELECT
           (SELECT stage FROM collab_chains WHERE chain_id='outer'),
           (SELECT stage FROM collab_chains WHERE chain_id='inner'),
           EXISTS(SELECT 1 FROM markers WHERE id='earlier'),
           EXISTS(SELECT 1 FROM markers WHERE id='later')`).Scan(&first, &second, &earlier, &later); err != nil {
			t.Fatal(err)
		}
		return
	}
	var premature bool
	got.Outer, got.Inner, got.Earlier, premature = state()
	if premature {
		t.Fatal("unexpected later marker")
	}
	// A normal write would silently start a new transaction after ROLLBACK.
	// Releasing the original savepoint proves we can still use this one.
	_, err = conn.ExecContext(ctx, "RELEASE before_update")
	got.Active = err == nil
	if got.Active {
		exec("INSERT INTO markers VALUES ('later')")
	} else if !strings.Contains(err.Error(), "no such savepoint") {
		t.Fatal(err)
	}
	_, err = conn.ExecContext(ctx, "COMMIT")
	got.Committed = err == nil
	if err != nil && !strings.Contains(err.Error(), "no transaction is active") {
		t.Fatal(err)
	}
	first, second, earlier, later := state()
	if first != got.Outer || second != got.Inner || earlier != got.Earlier {
		t.Fatal("row or earlier marker drift after commit")
	}
	got.Later = later
	return got
}
