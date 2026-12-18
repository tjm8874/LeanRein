package api

import (
	"net/http"
	"testing"
)

func TestForkNullCutoffHTTP226(t *testing.T) {
	rig := newAPITestRig(t)
	const sessions = "/api/v1/sessions/"
	post := func(t *testing.T, path string, body map[string]any, want int) map[string]any {
		t.Helper()
		code, result, _ := rig.callJSON(http.MethodPost, sessions+path, body, nil)
		if code != want {
			t.Fatalf("POST %s: status=%d body=%v", path, code, result)
		}
		return result
	}
	parent := post(t, "sess-default/events", map[string]any{"text": "parent", "kind": "tool_result"}, http.StatusCreated)
	post(t, "sess-default/fork", map[string]any{
		"child_session_id": "child", "forked_at_event_id": parent["event_id"],
	}, http.StatusCreated)
	local := post(t, "child/events", map[string]any{"text": "local", "trust": "principal"}, http.StatusCreated)
	post(t, "child/fork", map[string]any{
		"child_session_id": "grand", "forked_at_event_id": local["event_id"],
	}, http.StatusCreated)

	// Positive control before injecting the nullable DB state that the fork API never writes.
	code, result, _ := rig.callJSON(http.MethodGet, sessions+"grand/events", nil, nil)
	if events, ok := result["events"].([]any); code != http.StatusOK || !ok || len(events) != 2 {
		t.Fatalf("expected parent and child events before NULL cutoff: %d %v", code, result)
	}
	if _, err := rig.st.DB().Exec("UPDATE sessions SET forked_at_event_id=NULL WHERE id='child'"); err != nil {
		t.Fatal(err)
	}
	for _, sid := range []string{"child", "grand"} {
		t.Run("LeanRein.RelationalSqlSpec.null_cutoff_keeps_leaf/"+sid, func(t *testing.T) {
			code, result, _ := rig.callJSON(http.MethodGet, sessions+sid+"/events", nil, nil)
			events, ok := result["events"].([]any)
			if code != http.StatusOK || !ok || len(events) != 1 || events[0].(map[string]any)["event_id"] != local["event_id"] {
				t.Fatalf("expected only the child event: %d %v", code, result)
			}
		})
		t.Run("LeanRein.RelationalSqlSpec.null_cutoff_local_event/"+sid, func(t *testing.T) {
			run := post(t, sid+"/runs", map[string]any{
				"run_id": "run-" + sid, "idempotency_key": "key-" + sid, "prompt": "check taint",
			}, http.StatusAccepted)
			if run["taint_class"] != "repo_pinned" {
				t.Fatalf("expected child taint only: %v", run)
			}
		})
	}
}
