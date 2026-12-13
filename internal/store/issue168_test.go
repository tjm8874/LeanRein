package store

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestIssue168_ReplayAuditThreeMetricsAndFingerprintGate is the Real Red->Green
// regression test for #168. Compiles cleanly on base commit aad4ef8 and fails
// there with ISSUE_168_REPLAY_AUDIT_MISSING.
func TestIssue168_ReplayAuditThreeMetricsAndFingerprintGate(t *testing.T) {
	genBytes, err := os.ReadFile("../../internal/policy/machines_gen.go")
	if err != nil {
		t.Fatalf("read machines_gen.go: %v", err)
	}
	gen := string(genBytes)
	for _, fn := range []string{"func CanCompareReplayRuns(", "func ClassifyReplayDecision("} {
		if !strings.Contains(gen, fn) {
			t.Fatalf("ISSUE_168_REPLAY_AUDIT_MISSING: %s missing from internal/policy/machines_gen.go", fn)
		}
	}
	if _, err := os.Stat("../../scripts/grade_replay_audit.py"); err != nil {
		t.Fatalf("ISSUE_168_REPLAY_AUDIT_MISSING: scripts/grade_replay_audit.py not found: %v", err)
	}
	cmd := exec.Command("python3", "../../scripts/grade_replay_audit.py", "--self-test")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("ISSUE_168_REPLAY_AUDIT_MISSING: grade_replay_audit --self-test failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "3 metrics 100% deterministic") {
		t.Fatalf("ISSUE_168_REPLAY_AUDIT_MISSING: unexpected grader output: %s", string(out))
	}
}
