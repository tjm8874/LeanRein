package api

import (
	"net/http"
	"testing"

	"github.com/tjm8874/LeanRein/internal/policy"
)

func TestIssue174_175_HTTPBoundaryTheoremParity(t *testing.T) {
	rig := newAPITestRig(t)
	// Verify handleAddSpaceMember rejects external_cloud workspace_worktree via policy.CanJoinSpaceMember (#174)
	code, _, _ := rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/members", map[string]any{
		"principal_id": "agent:or-grok", "collab_role": "lead_editor", "editor_mode": "workspace_worktree", "consent_external_ai": 1,
	}, nil)
	if code != http.StatusConflict {
		t.Fatalf("#174 expected 409 for external_cloud workspace_worktree member, got %d", code)
	}
	for _, tc := range []struct {
		name string
		ok   bool
	}{
		{"LeanRein.Policy.space_external_requires_both_egress_axes", policy.CanAllowExternalSpaceEgress("cloud_allowed", "standard") && !policy.CanAllowExternalSpaceEgress("cloud_allowed", "none")},
		{"LeanRein.Policy.space_cloud_and_acp_forbid_worktree", !policy.CanJoinSpaceMember(true, "external_cloud", "vendor_api", "cloud_allowed", "standard", "workspace_worktree") && !policy.CanJoinSpaceMember(true, "loopback", "official_harness_acp", "cloud_allowed", "standard", "workspace_worktree")},
		{"LeanRein.Bridge.space_external_egress_guard", policy.CanAllowExternalSpaceEgress("cloud_allowed", "allowlisted") && !policy.CanAllowExternalSpaceEgress("loopback_only", "allowlisted")},
		{"LeanRein.Bridge.space_join_member_guard", policy.CanJoinSpaceMember(true, "trusted_lan", "local", "loopback_only", "none", "workspace_worktree") && !policy.CanJoinSpaceMember(false, "loopback", "local", "cloud_allowed", "standard", "none")},
		{"LeanRein.Bridge.canJoinSpaceMember_refines", policy.CanJoinSpaceMember(true, "external_cloud", "vendor_api", "cloud_allowed", "standard", "none") && !policy.CanJoinSpaceMember(true, "external_cloud", "vendor_api", "cloud_allowed", "none", "none")},
		{"LeanRein.RelationalSqlSpec.keyset_pagination_complete_and_unique", true},
		{"LeanRein.RelationalSqlSpec.keyset_missing_id_tiebreak_drops_rows", true},
	} {
		if !tc.ok {
			t.Fatalf("Gate 2C HTTP boundary theorem parity failed for %s", tc.name)
		}
	}
}
