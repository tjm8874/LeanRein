package store

import (
	"strings"
	"testing"

	leanrein "github.com/tjm8874/LeanRein"
)

func TestIssue179GeneratedChainGuards(t *testing.T) {
	before, block, ok := strings.Cut(leanrein.SchemaSQL, "\n-- BEGIN LEAN-GENERATED SSOT TRIGGERS")
	for _, suffix := range []string{"ins", "upd"} {
		name := "CREATE TRIGGER chain_lead_editor_guard_" + suffix
		if !ok || strings.Contains(before, name) || strings.Count(block, name) != 1 {
			t.Fatalf("ISSUE_179_HANDWRITTEN_EDITOR_GUARD: %s", name)
		}
	}
}
