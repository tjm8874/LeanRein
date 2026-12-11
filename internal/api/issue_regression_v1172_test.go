package api

import (
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func runContractPython(t *testing.T, src string) {
	t.Helper()
	cmd := exec.Command("python3", "-c", src)
	cmd.Dir = "../.."
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
}

func TestIssue153_LockedPremiseSelection(t *testing.T) {
	runContractPython(t, `
import json,sys,tempfile
from pathlib import Path
sys.path.insert(0,'ci')
import check_lean_spec_faithfulness as c
locked=set(json.load(open('ci/theorem_locks.json')))
name='LeanRein.AgentLoop.hop_limit_safe_checkpoint'
rows=c.generate_premise_mutants(Path('spec/LeanRein/AgentLoop.lean').read_text(),{name})
assert {m['dropped_premise'].split()[0] for m in rows}=={'(hHop','(hBud'},rows
assert {n for p in Path('spec/LeanRein').rglob('*.lean') for n,_ in c._declarations(p.read_text())} >= locked
with tempfile.TemporaryDirectory(dir="spec/.lake") as d:
 p=Path(d)
 locks=p/'locks.json'
 def run(target):
  locks.write_text(json.dumps({target:'hash'}))
  return c.run_spec_premise_mutation(p,locks)
 source="""namespace A
section
namespace B
theorem needed (x : Nat) (h : x = 1) : x = 1 := by exact h
theorem unused (x : Nat) (h : x = 1) : x = x := by rfl
theorem bare : True := by trivial
end B
end
end A
namespace C
theorem needed (x : Nat) (h : x = 1) : x = x := by rfl
end C
"""
 (p/'Sample.lean').write_text(source)
 r=run('A.B.needed')
 assert r['status']=='PASS' and r['total_mutants']==r['killed']==1,r
 r=run('A.B.unused')
 assert r['status']=='FAIL' and r['survived']==1,r
 for target in ['A.B.bare','Absent.needed']:
  r=run(target)
  assert r['status']=='FAIL' and not r['total_mutants'] and r['detail'],r
`)
}

func TestIssue154_UniqueMethodResolution(t *testing.T) {
	runContractPython(t, `
from pathlib import Path
import json,sys,tempfile
sys.path.insert(0,'scripts')
from query_method_contract import query_method_contract as lookup
root=Path('.')
m='PrepareReserveAndDispatchPeerAtomic'
a=lookup(root,m)
b=lookup(root,m,'internal/store/ledger_dispatch.go')
assert any(x['issue']==131 and x['reference_only'] for x in a['related_issue_contracts']),a
assert a['related_issue_contracts']==b['related_issue_contracts'] and a['rules']==b['rules']
assert a['handler_verification_status']=='not_executed_static_lookup_only'
assert lookup(root,'MissingMethod')['unresolved']
with tempfile.TemporaryDirectory() as tmp:
 root=Path(tmp)
 ci=root/'ci'
 (ci/'issue_contracts').mkdir(parents=True)
 rules=[]
 for i,f in enumerate(['a.go','b.go']):
  rules.append(dict(file=f,method='Same',required_call='*.F'+str(i),reason='test'))
  (ci/f'issue_contracts/issue_{i}.json').write_text(json.dumps(dict(issue=i,required_production_callsites=[dict(file=f,pattern='Same')])))
 (ci/'policy_wiring_rules.gen.json').write_text(json.dumps(dict(ast_method_wiring_rules=rules,forbidden_cliff_patterns=[dict(regex='999',description='dummy')])))
 assert len(lookup(root,'Same')['ambiguous_candidates'])==2
 for i,f in enumerate(['a.go','b.go']):
  x=lookup(root,'Same',f)
  assert not x['ambiguous_candidates'] and [c['issue'] for c in x['related_issue_contracts']]==[i],x
`)
}

func TestIssue155_ChainContinuation(t *testing.T) {
	r := newAPITestRig(t)
	for _, end := range []string{"completed", "aborted", "budget", "limit", "overflow"} {
		code, v, _ := r.callJSON("POST", "/api/v1/chains", map[string]any{"chain_id": end, "max_collab_hops": 2, "chain_budget_micro_usd": 100}, nil)
		if code != 201 {
			t.Fatal(v)
		}
		hop := func(stage string, amount int64, expected int, want string, n int, reserved int64) {
			t.Helper()
			c, out, _ := r.callJSON("POST", "/api/v1/chains/"+end+"/advance", map[string]any{"next_stage": stage, "reserve_micro_usd": amount}, nil)
			var s string
			var h int
			var b int64
			if err := r.st.DB().QueryRow("SELECT stage, hop_count, reserved_micro_usd FROM collab_chains WHERE chain_id=?", end).Scan(&s, &h, &b); err != nil {
				t.Fatal(err)
			}
			if c != expected || s != want || h != n || b != reserved || (c == 200 && (out["stage"] != s || out["hop_count"] != float64(n) || out["reserved_micro_usd"] != float64(b))) {
				t.Fatalf("%s got %d %v, persisted %s %d %d", end, c, out, s, h, b)
			}
		}
		hop("scouting", 10, 200, "scouting", 1, 10)
		hop("scouting", -1, 400, "scouting", 1, 10)
		switch end {
		case "budget":
			hop("scouting", 91, 200, "waiting_human_checkpoint", 1, 10)
		case "overflow":
			hop("scouting", math.MaxInt64, 200, "waiting_human_checkpoint", 1, 10)
		case "limit":
			hop("scouting", 90, 200, "scouting", 2, 100)
			hop("scouting", 0, 200, "waiting_human_checkpoint", 2, 100)
		default:
			hop(end, 0, 200, end, 2, 10)
			hop("scouting", 0, 409, end, 2, 10)
		}
	}
}

// LeanRein.Policy.CanResumeParkedRun.correct
func TestIssue65_HostResume(t *testing.T) {
	r := newAPITestRig(t)
	post := func(path string, b any, want int) map[string]any {
		t.Helper()
		c, v, _ := r.callJSON("POST", "/api/v1/"+path, b, nil)
		if c != want {
			t.Fatalf("%s: %d %v", path, c, v)
		}
		return v
	}
	post("sessions/sess-default/runs", map[string]any{"run_id": "hold"}, 202)
	post("approvals", map[string]any{"approval_id": "hold-a", "run_id": "hold", "target_resource": "read", "risk_score_bps": 1000}, 201)
	step := func(obs map[string]any, want int) map[string]any {
		t.Helper()
		obs["BudgetOK"] = true
		return post("runs/hold/step", map[string]any{"obs": obs}, want)
	}
	v := step(map[string]any{"NeedsApproval": true, "approval_id": "hold-a"}, 200)
	if v["state"].(map[string]any)["pending_approval_id"] != "hold-a" {
		t.Fatal("#65 missing persisted approval binding", v)
	}
	step(map[string]any{"resume_approval_id": "hold-a"}, 409)
	post("approvals/hold-a", map[string]any{"use_session_token": true}, 200)
	step(map[string]any{"resume_approval_id": "other"}, 409)
	step(map[string]any{"resume_approval_id": "hold-a", "NeedsApproval": true, "ModelCompleted": true, "approval_id": "hold-a"}, 409)
	step(map[string]any{"resume_approval_id": "hold-a"}, 200)
	step(map[string]any{"resume_approval_id": "hold-a"}, 409)
	step(map[string]any{"NeedsApproval": true, "approval_id": "hold-a"}, 409)
}

func TestIssue66_FirstPinIsOptIn(t *testing.T) {
	r := newAPITestRig(t)
	payload := map[string]any{"server_id": "new", "tools": []map[string]any{{"tool_name": "lookup", "description": "one", "schema_json": "{}"}}}
	pin := func(headers map[string]string, code int, want float64) {
		t.Helper()
		c, v, _ := r.callJSON("POST", "/api/v1/mcp/verify-pins", payload, headers)
		if c != code || c == 200 && v["pinned"] != want {
			t.Fatalf("#66 first pin must be explicit: %d %v", c, v)
		}
	}
	pin(nil, 200, 0)
	payload["approve_new"] = true
	tok := r.srv.Auth.IssueSessionToken("human:owner", 60)
	pin(map[string]string{"Authorization": "Bearer " + tok, "Origin": r.ts.URL}, 403, 0)
	pin(nil, 200, 1)
}

// LeanRein.Policy.CanReturnToolArtifact.correct
func TestIssue83_ToolOverflow(t *testing.T) {
	r := newAPITestRig(t)
	const path = "/api/v1/sessions/sess-default/events"
	payload := map[string]any{"kind": "tool_result", "text": strings.Repeat("abcdef", 1700)}
	code, v, _ := r.callJSON("POST", path, payload, nil)
	id, _ := v["artifact_id"].(string)
	if code != 201 || id == "" {
		t.Fatal("#83 missing overflow artifact", code, v)
	}
	get := func(want int) {
		t.Helper()
		c, out, _ := r.callJSON("GET", "/api/v1/artifacts/"+id, nil, nil)
		if c != want || c == 200 && out["text"] != payload["text"] {
			t.Fatal(c)
		}
	}
	get(200)
	dir := filepath.Join(filepath.Dir(r.st.DBPath()), "overflow")
	if err := os.WriteFile(filepath.Join(dir, id), []byte("mismatch"), 0600); err != nil {
		t.Fatal(err)
	}
	get(404)
	if err := os.Rename(dir, dir+"-moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, []byte("block"), 0600); err != nil {
		t.Fatal(err)
	}
	if c, _, _ := r.callJSON("POST", path, payload, nil); c != 409 {
		t.Fatal("failed spill must fail append", c)
	}
	_, hist, _ := r.callJSON("GET", path, nil, nil)
	if len(hist["events"].([]any)) != 1 {
		t.Fatal("unexpected event persisted")
	}
}

// LeanRein.Policy.CanRecordCanary.correct
func TestIssue33_CanaryBoundary(t *testing.T) {
	r := newAPITestRig(t)
	r.callJSON("POST", "/api/v1/sessions/sess-default/runs", map[string]any{"run_id": "canary"}, nil)
	for _, score := range []int{6999, 7000, 10001} {
		c, _, _ := r.callJSON("POST", "/api/v1/runs/canary/step", map[string]any{"obs": map[string]any{"BudgetOK": true, "canary_score_bps": score}}, nil)
		_, s, _ := r.callJSON("GET", "/api/v1/status", nil, nil)
		if s["model_regression_suspected"] != (score < 7000) || (score > 10000 && c != 409) || (score <= 10000 && c != 200) {
			t.Fatal("#33 canary boundary mismatch", score, c, s)
		}
	}
}
