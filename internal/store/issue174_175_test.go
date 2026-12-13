package store

import (
	"os"
	"strings"
	"testing"
)

// TestIssue174_SpaceTriggersAndPredicatesSSOT is the Real Red->Green test for #174.
// Compiles cleanly on base commit 8c644d33 and fails with ISSUE_174_SPACE_SSOT_MISSING.
func TestIssue174_SpaceTriggersAndPredicatesSSOT(t *testing.T) {
	schemaBytes, err := os.ReadFile("../../db/schema.sql")
	if err != nil {
		t.Fatalf("read schema.sql: %v", err)
	}
	schema := string(schemaBytes)
	bIdx := strings.Index(schema, "-- BEGIN LEAN-GENERATED SSOT TRIGGERS")
	eIdx := strings.Index(schema, "-- END LEAN-GENERATED SSOT TRIGGERS")
	if bIdx < 0 || eIdx <= bIdx {
		t.Fatalf("ISSUE_174_SPACE_SSOT_MISSING: SSOT trigger markers missing")
	}
	ssot := schema[bIdx:eIdx]
	for _, trg := range []string{
		"CREATE TRIGGER space_member_guard_ins",
		"CREATE TRIGGER space_member_guard_upd",
		"CREATE TRIGGER revoke_cascades_space_members",
		"CREATE TRIGGER external_effects_consume_approval",
		"CREATE TRIGGER project_egress_downgrade_evicts_external",
		"CREATE TRIGGER consent_revocation_cancels_prepared_peer_dispatch",
	} {
		if !strings.Contains(ssot, trg) {
			t.Fatalf("ISSUE_174_SPACE_SSOT_MISSING: %s not emitted in Lean SSOT trigger block", trg)
		}
	}
	genBytes, err := os.ReadFile("../../internal/policy/machines_gen.go")
	if err != nil {
		t.Fatalf("read machines_gen.go: %v", err)
	}
	gen := string(genBytes)
	for _, fn := range []string{"func CanAllowExternalSpaceEgress(", "func CanJoinSpaceMember("} {
		if !strings.Contains(gen, fn) {
			t.Fatalf("ISSUE_174_SPACE_SSOT_MISSING: %s missing from internal/policy/machines_gen.go", fn)
		}
	}
}

// TestIssue175_LinearizabilityAndKeysetRelationalSpec is the Real Red->Green test for #175.
// Compiles cleanly on base commit 8c644d33 and fails with ISSUE_175_LINEARIZABILITY_KEYSET_MISSING.
func TestIssue175_LinearizabilityAndKeysetRelationalSpec(t *testing.T) {
	relBytes, err := os.ReadFile("../../spec/LeanRein/RelationalSqlSpec.lean")
	if err != nil {
		t.Fatalf("read RelationalSqlSpec.lean: %v", err)
	}
	rel := string(relBytes)
	for _, sym := range []string{
		"theorem keyset_pagination_complete_and_unique",
		"theorem keyset_missing_id_tiebreak_drops_rows",
	} {
		if !strings.Contains(rel, sym) {
			t.Fatalf("ISSUE_175_LINEARIZABILITY_KEYSET_MISSING: %s missing from RelationalSqlSpec.lean", sym)
		}
	}
	cliBytes, err := os.ReadFile("../../spec/LeanRein/OracleCli.lean")
	if err != nil {
		t.Fatalf("read OracleCli.lean: %v", err)
	}
	if !strings.Contains(string(cliBytes), "rel-keyset-batch") {
		t.Fatalf("ISSUE_175_LINEARIZABILITY_KEYSET_MISSING: rel-keyset-batch missing from OracleCli.lean")
	}
	if _, err := os.Stat("linearizability_conformance_test.go"); err != nil {
		t.Fatalf("ISSUE_175_LINEARIZABILITY_KEYSET_MISSING: linearizability_conformance_test.go missing")
	}
	creditsBytes, err := os.ReadFile("../../CREDITS.md")
	if err != nil {
		t.Fatalf("read CREDITS.md: %v", err)
	}
	credits := string(creditsBytes)
	for _, attr := range []string{"Porcupine", "FizzBee", "SQLution"} {
		if !strings.Contains(credits, attr) {
			t.Fatalf("ISSUE_175_LINEARIZABILITY_KEYSET_MISSING: %s attribution missing from CREDITS.md", attr)
		}
	}
}
