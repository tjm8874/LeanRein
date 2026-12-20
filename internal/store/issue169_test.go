package store

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestIssue169_CriticalDomainLoopSSOTAndInventory is the Real Red->Green
// regression test for #169. Compiles cleanly on base commit aad4ef8 and fails
// there with ISSUE_169_LOOP_SSOT_MISSING.
func TestIssue169_CriticalDomainLoopSSOTAndInventory(t *testing.T) {
	genBytes, err := os.ReadFile("../../internal/policy/machines_gen.go")
	if err != nil {
		t.Fatalf("read machines_gen.go: %v", err)
	}
	gen := string(genBytes)
	for _, fn := range []string{"func CanContinueBoundedScan(", "func CanContinueProgressScan(", "func CanRetryStep("} {
		if !strings.Contains(gen, fn) {
			t.Fatalf("ISSUE_169_LOOP_SSOT_MISSING: %s missing from internal/policy/machines_gen.go", fn)
		}
	}
	for _, path := range []string{"../../ci/loop_inventory.json", "../../ci/check_loop_inventory.py"} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("ISSUE_169_LOOP_SSOT_MISSING: %s missing: %v", path, err)
		}
	}
	cmd := exec.Command("python3", "../../ci/check_loop_inventory.py")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("ISSUE_169_LOOP_SSOT_MISSING: check_loop_inventory.py failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "30/30 critical-domain loops classified") {
		t.Fatalf("ISSUE_169_LOOP_SSOT_MISSING: unexpected loop inventory output: %s", string(out))
	}
}
