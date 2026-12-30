package api

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// LeanRein.CheckpointResumeContract.once and LeanRein.CheckpointResumeContract.stale
// are checked against the second park of the same run, including its persisted span count.
func TestResume254(t *testing.T) {
	const bin = "../../spec/.lake/build/bin/leanrein-oracle"
	if _, err := os.Stat(bin); os.IsNotExist(err) && os.Getenv("LEANREIN_REQUIRE_ORACLE") != "1" {
		t.Skip("build Lean oracle for parity")
	}
	data, err := exec.Command(bin, "resume-vectors").Output()
	lines := strings.Fields(string(data))
	if err != nil || len(lines) != 4 {
		t.Fatal(lines, err)
	}
	for _, line := range lines {
		t.Run(line, func(t *testing.T) {
			fields := strings.Split(line, "|")
			r := newAPITestRig(t)
			post := func(path string, b any, want int) {
				t.Helper()
				code, body, _ := r.callJSON("POST", "/api/v1/"+path, b, nil)
				if code != want {
					t.Fatalf("%s status=%d want=%d body=%v", path, code, want, body)
				}
			}
			post("sessions/sess-default/runs", map[string]any{"run_id": "run"}, 202)
			step := func(obs map[string]any, want int) {
				t.Helper()
				obs["BudgetOK"] = true
				post("runs/run/step", map[string]any{"obs": obs}, want)
			}
			park := func(id string, approved bool) {
				post("approvals", map[string]any{"approval_id": id, "run_id": "run", "target_resource": "read", "risk_score_bps": 1000}, 201)
				step(map[string]any{"NeedsApproval": true, "approval_id": id}, 200)
				if approved {
					post("approvals/"+id, map[string]any{"use_session_token": true}, 200)
				}
			}
			park("old", true)
			step(map[string]any{"resume_approval_id": "old"}, 200)
			park("current", fields[1] == "true")
			spans := func() int {
				var n int
				if err := r.st.DB().QueryRow("SELECT count(*) FROM run_spans WHERE run_id='run' AND kind='step'").Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n
			}
			before := spans()
			if before != 3 {
				t.Fatal("wrong number of commits before second resume", before)
			}
			for i, want := range fields[2:] {
				status := 409
				if i == 0 && want == "1" {
					status = 200
				}
				step(map[string]any{"resume_approval_id": fields[0]}, status)
				if got := spans() - before; fmt.Sprint(got) != want {
					t.Fatal("wrong number of commits", got, want)
				}
			}
		})
	}
}

// Cross-check reduction only for two disjoint runs with no billing or effects.
// Operations on the same run must retain their order.
func TestIndependentResume254(t *testing.T) {
	type observation struct {
		statuses    [2]int
		spans       int
		state, loop string
	}
	replay := func(order string) [2]observation {
		t.Helper()
		r := newAPITestRig(t)
		var result [2]observation
		post := func(path string, payload map[string]any, want int) int {
			t.Helper()
			code, body, _ := r.callJSON("POST", "/api/v1/"+path, payload, nil)
			if code != want {
				t.Fatalf("%s %s status=%d want=%d body=%v", order, path, code, want, body)
			}
			return code
		}
		for _, id := range []string{"a", "b"} {
			post("sessions/sess-default/runs", map[string]any{"run_id": id}, 202)
			post("approvals", map[string]any{"run_id": id, "approval_id": "ok-" + id, "target_resource": "read", "risk_score_bps": 1000}, 201)
			post("runs/"+id+"/step", map[string]any{"obs": map[string]any{"NeedsApproval": true, "BudgetOK": true, "approval_id": "ok-" + id}}, 200)
			post("approvals/ok-"+id, map[string]any{"use_session_token": true}, 200)
		}
		var calls [2]int
		for _, key := range order {
			i, id := key-'a', string(key)
			result[i].statuses[calls[i]] = post("runs/"+id+"/step", map[string]any{"obs": map[string]any{
				"BudgetOK": true, "resume_approval_id": "ok-" + id,
			}}, [2]int{200, 409}[calls[i]])
			calls[i]++
		}
		for i, id := range []string{"a", "b"} {
			row := &result[i]
			err := r.st.DB().QueryRow(`SELECT status,loop_state_json,
                (SELECT count(*) FROM run_spans WHERE run_id=r.run_id AND kind='step')
                FROM runs r WHERE r.run_id=?`, id).Scan(&row.state, &row.loop, &row.spans)
			if err != nil || row.spans != 2 {
				t.Fatal(order, id, row, err)
			}
		}
		return result
	}
	canonical := replay("aabb")
	for _, order := range []string{"abab", "abba", "baab", "baba", "bbaa"} {
		if got := replay(order); got != canonical {
			t.Fatalf("unsafe reduction %s %+v vs %+v", order, got, canonical)
		}
	}
}
