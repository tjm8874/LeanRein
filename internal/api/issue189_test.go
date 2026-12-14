package api

import (
	"testing"

	"github.com/tjm8874/LeanRein/internal/policy"
)

// LeanRein.Bridge.finalized_total_guard and LeanRein.Bridge.finalized_total_complete.
func TestIssue189OnlyCompleteTotals(t *testing.T) {
	for _, overflow := range []bool{false, true} {
		for _, more := range []bool{false, true} {
			if policy.CanUseFinalizedTotal(overflow, more) != (!overflow && !more) {
				t.Fatalf("overflow=%t more=%t", overflow, more)
			}
		}
	}
}
