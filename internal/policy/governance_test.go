package policy

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestGovernanceTable(t *testing.T) {
	oracle := strings.Fields(os.Getenv("LEANREIN_GOVERNANCE_TABLE"))
	if len(oracle) != 0 && len(oracle) != 64 {
		t.Fatal("incomplete Lean oracle table")
	}
	for i := 0; i < 16; i++ {
		a, b, c, d := i&1 != 0, i&2 != 0, i&4 != 0, i&8 != 0
		actual := []bool{CanBindAIPeerConnector(a, b, c, d), CanBindACPOwner(a, b), CanAssignProjectRole(a, b, c), CanMutateProjectOwner(a, b, c, d)}
		want := []bool{!a || b && c && d, !a || b, !(a || b) || c, !a || b && c || d}
		for j, v := range actual {
			if v != want[j] || (len(oracle) != 0 && fmt.Sprint(v) != oracle[4*i+j]) {
				t.Fatalf("GOVERNANCE_MISMATCH vector=%d rule=%d got=%v", i, j, v)
			}
		}
	}
}
