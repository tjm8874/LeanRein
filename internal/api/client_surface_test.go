package api

import (
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"testing"
)

// Compare the public API primitives with the design. The future clients
// still need end-to-end tests of rendering, authentication and interaction.
func TestClientSurface(t *testing.T) {
	r := newAPITestRig(t)
	const sess = "/api/v1/sessions/sess-default"
	const runs = "/api/v1/runs/"
	call := func(method, path string, body any, want int) map[string]any {
		t.Helper()
		code, v, _ := r.callJSON(method, path, body, nil)
		if code != want {
			t.Fatalf("%s %s: %d want %d: %v", method, path, code, want, v)
		}
		return v
	}
	t.Run("LeanRein.ClientSurface.read_only_ceiling", func(t *testing.T) {
		v := call("POST", sess+"/runs?dry_estimate=true", map[string]any{"run_id": "plan", "prompt": "estimate"}, 200)
		if v["dry_estimate"] != true {
			t.Fatal(v)
		}
		call("GET", runs+"plan", nil, 404)
	})
	// LeanRein.ClientSurface.success_is_confirmed
	// LeanRein.ClientSurface.cancel_preserves_terminal
	t.Run("cancelAndConfirm", func(t *testing.T) {
		out, err := exec.Command("../../spec/.lake/build/bin/leanrein-gen", "--client-states").Output()
		if err != nil {
			t.Fatal("build spec with lake build first: ", err)
		}
		seed := call("POST", sess+"/runs", map[string]any{"run_id": "seed", "prompt": "sample"}, 202)
		if seed["run_id"] != "seed" || call("GET", runs+"seed", nil, 200)["status"] != "running" {
			t.Fatal(seed)
		}
		rows := strings.Split(strings.TrimSpace(string(out)), "\n")
		if len(rows) != 8 {
			t.Fatal(rows)
		}
		for _, line := range rows {
			fields := strings.Split(line, "\t")
			if len(fields) != 3 {
				t.Fatal(line)
			}
			s, want, exit := fields[0], fields[1], fields[2]
			id := "check-" + s
			_, err := r.st.DB().Exec(`INSERT INTO runs(run_id,session_id,requester_principal_id,billing_project_id,idempotency_key,request_sha256,profile_id,profile_version,tainted,taint_class,status,max_budget_micro_usd,started_at)
 SELECT ?,session_id,requester_principal_id,billing_project_id,?,request_sha256,profile_id,profile_version,tainted,taint_class,'queued',max_budget_micro_usd,started_at FROM runs WHERE run_id='seed'`, id, id)
			if err == nil {
				_, err = r.st.DB().Exec("UPDATE runs SET status=? WHERE run_id=?", s, id)
			}
			if err != nil {
				t.Fatal(s, err)
			}
			before := call("GET", runs+id, nil, 200)["status"]
			code := map[string]string{"completed": "0", "failed": "1", "cancelled": "130"}[s]
			if code == "" {
				code = "-"
			}
			if before != s || exit != code {
				t.Fatal(line, before)
			}
			got := call("POST", runs+id+"/cancel", nil, 200)
			after := call("GET", runs+id, nil, 200)
			if got["status"] != want || after["status"] != want {
				t.Fatal(line, got, after)
			}
		}
	})
	// LeanRein.ClientSurface.approval_bound
	// LeanRein.ClientSurface.override_requires_review
	t.Run("reviewSubject", func(t *testing.T) {
		var prior string
		for _, id := range []string{"first", "second"} {
			v := call("POST", "/api/v1/approvals", map[string]any{"approval_id": id, "action_scope": "trust_core_override", "target_resource": "core", "command_preview": "change " + id, "risk_score_bps": 0}, 201)
			d, _ := v["summary_sha256"].(string)
			if d == "" || d == prior {
				t.Fatal(v)
			}
			prior = d
			call("POST", "/api/v1/approvals/"+id, map[string]any{"use_session_token": true}, 409)
		}
	})
	// LeanRein.ClientSurface.cursor_never_regresses
	// LeanRein.ClientSurface.replay_is_idempotent
	t.Run("replay", func(t *testing.T) {
		add := func() int64 {
			return int64(call("POST", sess+"/events", map[string]any{"text": "event"}, 201)["event_id"].(float64))
		}
		a, b := add(), add()
		replay := func(k int64) string {
			req, err := http.NewRequest("GET", fmt.Sprintf("%s%s/stream?after_event_id=%d", r.ts.URL, sess, k), nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+r.adminToken)
			res, err := r.client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			raw, err := io.ReadAll(res.Body)
			if err != nil || res.StatusCode != 200 {
				t.Fatal(err, res.StatusCode)
			}
			return string(raw)
		}
		first, again := replay(a), replay(b)
		mark := fmt.Sprintf("event: replay_sync\ndata: {\"watermark_event_id\":%d}", b)
		if first != replay(a) || !strings.Contains(first, fmt.Sprintf("id: %d\n", b)) || !strings.Contains(first, mark) || !strings.Contains(again, mark) || strings.Contains(again, "event: session_event") {
			t.Fatal(first, again)
		}
	})
}
