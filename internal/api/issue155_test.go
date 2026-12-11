package api

import (
	"context"
	"net/http"
	"testing"
)

// TestIssue155_ScoutingSelfTransitionMatchesLeanAndSQLite verifies #155:
// With stage=scouting, next_stage=scouting, hop=0/2, spent=0, reserved=0, budget=100, reserve=10:
// 1. Normal HTTP API POST /api/v1/chains/:id/advance returns 200 (not 409) and persists hop=1, reserved=10, stage=scouting.
// 2. Reaching max_collab_hops or exceeding budget by +1 transitions to waiting_human_checkpoint without increasing hop/reserved.
// 3. Terminal stages (`completed`, `aborted`) remain strictly rejected with 409.
func TestIssue155_ScoutingSelfTransitionMatchesLeanAndSQLite(t *testing.T) {
	rig := newAPITestRig(t)
	ctx := context.Background()

	code, _, _ := rig.callJSON(http.MethodPost, "/api/v1/chains", map[string]any{
		"chain_id":               "ch-155-scout",
		"max_collab_hops":        2,
		"chain_budget_micro_usd": 100,
	}, nil)
	if code != http.StatusCreated {
		t.Fatalf("create chain failed: %d", code)
	}

	// 1. scouting -> scouting continuation (hop 0->1, reserved 0->10) MUST return 200!
	c1, r1, _ := rig.callJSON(http.MethodPost, "/api/v1/chains/ch-155-scout/advance", map[string]any{
		"next_stage":        "scouting",
		"reserve_micro_usd": 10,
	}, nil)
	if c1 != http.StatusOK {
		t.Fatalf("#155 expected HTTP 200 for scouting -> scouting continuation, got %d (%+v)", c1, r1)
	}
	var dbStage string
	var dbHop int
	var dbRes int64
	if err := rig.st.DB().QueryRowContext(ctx,
		"SELECT stage, hop_count, reserved_micro_usd FROM collab_chains WHERE chain_id = 'ch-155-scout'",
	).Scan(&dbStage, &dbHop, &dbRes); err != nil {
		t.Fatalf("DB re-read failed: %v", err)
	}
	if dbStage != "scouting" || dbHop != 1 || dbRes != 10 {
		t.Fatalf("#155 DB mismatch after scouting->scouting: stage=%q hop=%d res=%d, want scouting/1/10", dbStage, dbHop, dbRes)
	}

	// 2. Budget +1 overrun (91 > remaining 90) -> waiting_human_checkpoint, hop & reserved unchanged.
	cOver, rOver, _ := rig.callJSON(http.MethodPost, "/api/v1/chains/ch-155-scout/advance", map[string]any{
		"next_stage":        "scouting",
		"reserve_micro_usd": 91,
	}, nil)
	if cOver != http.StatusOK || rOver["stage"].(string) != "waiting_human_checkpoint" ||
		int(rOver["hop_count"].(float64)) != 1 || int(rOver["reserved_micro_usd"].(float64)) != 10 {
		t.Fatalf("#155 budget+1 overrun must checkpoint without incrementing hop/reserved: code=%d resp=%+v", cOver, rOver)
	}

	// 3. Complete chain, then verify terminal `completed` rejects further advance with 409.
	cComp, _, _ := rig.callJSON(http.MethodPost, "/api/v1/chains/ch-155-scout/advance", map[string]any{
		"next_stage":        "completed",
		"reserve_micro_usd": 0,
	}, nil)
	if cComp != http.StatusOK {
		t.Fatalf("transition to completed failed: %d", cComp)
	}
	cTerm, _, _ := rig.callJSON(http.MethodPost, "/api/v1/chains/ch-155-scout/advance", map[string]any{
		"next_stage":        "scouting",
		"reserve_micro_usd": 0,
	}, nil)
	if cTerm != http.StatusConflict {
		t.Fatalf("#155 expected HTTP 409 out of terminal completed stage, got %d", cTerm)
	}
}
