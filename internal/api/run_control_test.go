package api

import (
	"context"
	"net/http/httptest"
	"testing"
)

func TestRunControlCommittedState(t *testing.T) {
	r := newAPITestRig(t)
	const root = "/api/v1/runs/"
	post := func(path string, body any, want int) map[string]any {
		t.Helper()
		code, v, _ := r.callJSON("POST", path, body, nil)
		if code != want {
			t.Fatalf("%s: %d want %d: %v", path, code, want, v)
		}
		return v
	}
	for _, op := range []string{"cancel", "takeover", "return-control"} {
		post(root+"missing/"+op, nil, 404)
	}
	for _, end := range []string{"completed", "failed", "cancelled"} {
		path := root + end
		post("/api/v1/sessions/sess-default/runs", map[string]any{"run_id": end, "prompt": "test"}, 202)
		if end == "cancelled" {
			post(path+"/takeover", nil, 200)
			post(path+"/cancel", map[string]any{"reason": "original"}, 200)
		} else {
			post(path+"/step", map[string]any{"obs": map[string]bool{"ModelCompleted": true, "BudgetOK": end == "completed"}}, 200)
		}
		_, before, _ := r.callJSON("GET", path, nil, nil)
		if before["status"] != end {
			t.Fatal(before)
		}
		for _, op := range []string{"cancel", "takeover", "return-control"} {
			v := post(path+"/"+op, nil, 200)
			_, after, _ := r.callJSON("GET", path, nil, nil)
			for _, k := range []string{"status", "stop_reason", "human_takeover"} {
				returned := (op == "cancel") != (k == "human_takeover")
				if before[k] != after[k] || (returned && v[k] != after[k]) {
					t.Fatalf("%s %s disagrees: before=%v response=%v after=%v", op, k, before, v, after)
				}
			}
		}
	}
	post("/api/v1/sessions/sess-default/runs", map[string]any{"run_id": "active"}, 202)
	post(root+"active/cancel", map[string]any{"reason": 42}, 400)
	// Scope is supplied by the hub, never by the HTTP body.
	other := &Server{ProjectID: "other", Cfg: r.cfg, Store: r.st, Auth: r.srv.Auth}
	peer := httptest.NewServer(other.Handler())
	defer peer.Close()
	foreign := *r
	foreign.ts = peer
	for _, suffix := range []string{"", "/takeover", "/return-control", "/cancel"} {
		method := "POST"
		if suffix == "" {
			method = "GET"
		}
		if code, _, _ := foreign.callJSON(method, root+"active"+suffix, nil, nil); code != 404 {
			t.Fatalf("foreign project %s got %d", suffix, code)
		}
	}
	if _, err := r.st.DB().ExecContext(context.Background(), "CREATE TRIGGER control_failure BEFORE UPDATE ON runs BEGIN SELECT RAISE(ABORT, 'rollback'); END"); err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"takeover", "cancel"} {
		post(root+"active/"+op, nil, 500)
	}
	_, got, _ := r.callJSON("GET", root+"active", nil, nil)
	if got["status"] != "running" || got["human_takeover"] != false {
		t.Fatal(got)
	}
}
