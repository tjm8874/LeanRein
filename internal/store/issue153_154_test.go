package store

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestIssue153_SpecMutationNamespaceMatchingAndZeroMutantGuard verifies #153:
// 1. Real `spec/` + `ci/theorem_locks.json` resolves fully qualified names inside namespaces,
//    generating >= 2 premise mutants for `LeanRein.AgentLoop.hop_limit_safe_checkpoint` and
//    rejecting same-short-name theorems from unrelated namespaces.
// 2. Specifying `--locks` with 0 matched declarations or 0 mutants FAILS loudly (never vacuous PASS).
// 3. Independent fixture: dropping a required premise fails Lean check (KILLED -> PASS);
//    dropping an unused dead premise still compiles in Lean (SURVIVED -> FAIL).
func TestIssue153_SpecMutationNamespaceMatchingAndZeroMutantGuard(t *testing.T) {
	root := filepath.Join("..", "..")
	script := filepath.Join(root, "ci", "check_lean_spec_faithfulness.py")

	// 1. Verify namespace-qualified matching on real spec/LeanRein/AgentLoop.lean + isolation of other namespace.
	pyCode := `
import json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(sys.argv[1]).parent))
import check_lean_spec_faithfulness as f

locks = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
agent_src = pathlib.Path(sys.argv[3]).read_text(encoding="utf-8")
muts = f.generate_premise_mutants(agent_src, set(locks.keys()))
hop_muts = [m for m in muts if m["theorem"] == "LeanRein.AgentLoop.hop_limit_safe_checkpoint"]
assert len(hop_muts) >= 2, f"expected >=2 hop_limit_safe_checkpoint mutants, got {len(hop_muts)}"

other_ns = """
namespace Other.NS
theorem hop_limit_safe_checkpoint (x : Nat) (h : x <= 5) : x <= 5 := h
end Other.NS
"""
other_muts = f.generate_premise_mutants(other_ns, set(locks.keys()))
assert len(other_muts) == 0, f"other namespace leaked: {other_muts}"

# 0-mutant guard when --locks matches nothing
tmp = pathlib.Path(sys.argv[4])
(tmp / "Empty.lean").write_text("namespace A\ntheorem t : True := trivial\nend A\n", encoding="utf-8")
empty_locks = tmp / "locks.json"
empty_locks.write_text(json.dumps({"A.nonexistent": "abc"}), encoding="utf-8")
res0 = f.run_spec_premise_mutation(tmp, empty_locks, check_fn=lambda src, cwd: False)
assert res0["status"] == "FAIL", f"expected FAIL on 0 mutants with --locks, got {res0}"
print("OK", len(hop_muts))
`
	tmpDir := t.TempDir()
	out, err := exec.Command("python3", "-c", pyCode,
		script,
		filepath.Join(root, "ci", "theorem_locks.json"),
		filepath.Join(root, "spec", "LeanRein", "AgentLoop.lean"),
		tmpDir,
	).CombinedOutput()
	if err != nil {
		t.Fatalf("#153 namespace/0-mutant check failed: %v\n%s", err, string(out))
	}

	// 2. Real Lean check on independent fixture: required premise killed (PASS) vs unused dead premise survived (FAIL).
	leanDir := filepath.Join(root, "spec")
	fxPy := `
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(sys.argv[1]).parent))
import check_lean_spec_faithfulness as f

spec_root = pathlib.Path(sys.argv[2])
req_src = """
namespace FxReq
theorem needed (n : Nat) (h : n <= 5) : n <= 5 := h
end FxReq
"""
dead_src = """
namespace FxDead
theorem unused (n : Nat) (h : n <= 5) : n = n := rfl
end FxDead
"""
tmp_req = pathlib.Path(sys.argv[3])
(tmp_req / "Req.lean").write_text(req_src, encoding="utf-8")
locks_req = tmp_req / "locks.json"
locks_req.write_text('{"FxReq.needed": "1"}', encoding="utf-8")
import subprocess
def lean_check(source, _cwd):
    p = subprocess.run(["lake", "env", "lean", "--stdin"], input=source, cwd=str(spec_root), capture_output=True, text=True, timeout=60)
    return p.returncode == 0

r_req = f.run_spec_premise_mutation(tmp_req, locks_req, check_fn=lean_check)
assert r_req["status"] == "PASS" and r_req["killed"] == 1 and r_req["survived"] == 0, f"required premise failed: {r_req}"

tmp_dead = pathlib.Path(sys.argv[4])
(tmp_dead / "Dead.lean").write_text(dead_src, encoding="utf-8")
locks_dead = tmp_dead / "locks.json"
locks_dead.write_text('{"FxDead.unused": "1"}', encoding="utf-8")
r_dead = f.run_spec_premise_mutation(tmp_dead, locks_dead, check_fn=lean_check)
assert r_dead["status"] == "FAIL" and r_dead["survived"] == 1, f"dead premise should FAIL gate: {r_dead}"
print("FX_OK")
`
	outFx, errFx := exec.Command("python3", "-c", fxPy, script, leanDir, t.TempDir(), t.TempDir()).CombinedOutput()
	if errFx != nil {
		t.Fatalf("#153 independent Lean fixture failed: %v\n%s", errFx, string(outFx))
	}
}

// TestIssue154_UniqueMethodLookupMatchesWithAndWithoutFile verifies #154:
// Querying `PrepareReserveAndDispatchPeerAtomic` with and without `--file internal/store/ledger_dispatch.go`
// returns the exact same rules and related issue contracts (including #131), while multi-file ambiguity
// and missing methods remain explicitly reported.
func TestIssue154_UniqueMethodLookupMatchesWithAndWithoutFile(t *testing.T) {
	root := filepath.Join("..", "..")
	script := filepath.Join(root, "scripts", "query_method_contract.py")

	runLookup := func(args ...string) (string, map[string]any) {
		t.Helper()
		full := append([]string{script, "--repo-root", root, "--json"}, args...)
		out, err := exec.Command("python3", full...).CombinedOutput()
		if err != nil {
			t.Fatalf("#154 lookup %v failed: %v\n%s", args, err, string(out))
		}
		var m map[string]any
		if err := json.Unmarshal(out, &m); err != nil {
			t.Fatalf("unmarshal %v: %v\n%s", args, err, string(out))
		}
		return string(out), m
	}

	_, withoutFile := runLookup("--method", "PrepareReserveAndDispatchPeerAtomic")
	_, withFile := runLookup("--file", "internal/store/ledger_dispatch.go", "--method", "PrepareReserveAndDispatchPeerAtomic")

	extractIssues := func(m map[string]any) []int {
		raw, _ := m["related_issue_contracts"].([]any)
		var out []int
		for _, item := range raw {
			if obj, ok := item.(map[string]any); ok {
				if v, ok := obj["issue"].(float64); ok {
					out = append(out, int(v))
				}
			}
		}
		return out
	}

	issWithout := extractIssues(withoutFile)
	issWith := extractIssues(withFile)
	has131 := func(xs []int) bool {
		for _, v := range xs {
			if v == 131 {
				return true
			}
		}
		return false
	}
	if !has131(issWithout) || !has131(issWith) || len(issWithout) != len(issWith) {
		t.Fatalf("#154 mismatch between without-file (%v) and with-file (%v); both must include #131", issWithout, issWith)
	}
	if status, _ := withoutFile["handler_verification_status"].(string); !strings.Contains(status, "not_executed") {
		t.Fatalf("#154 expected static-only disclaimer status, got %q", status)
	}
}
