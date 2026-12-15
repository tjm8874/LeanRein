package api

import (
	"net/http"
	"testing"
)

// LeanRein.Bridge.bindPeer_guard, LeanRein.Bridge.bindPeer_refines, LeanRein.SSOTIr.peer_binding_sound
// LeanRein.Bridge.bindACP_guard, LeanRein.Bridge.bindACP_refines, LeanRein.SSOTIr.acp_human_owner
func TestIssue216ConnectorTransaction(t *testing.T) {
	r := newAPITestRig(t)
	body := map[string]any{"connector_id": "acp216", "peer_principal_id": "bot216", "vendor": "v",
		"transport": "official_harness_acp", "auth_kind": "vendor_cli_login", "credential_ref": "ref",
		"owner_principal_id": "agent:or-grok", "model_family": "m", "trust_zone": "external_cloud"}
	call := func(want int) {
		t.Helper()
		code, response, _ := r.callJSON(http.MethodPost, "/api/v1/peer-connectors", body, nil)
		if code != want {
			t.Fatalf("got %d, want %d: %v", code, want, response)
		}
		if want == http.StatusConflict {
			var count int
			if err := r.st.DB().QueryRow("SELECT COUNT(*) FROM peer_connectors WHERE connector_id='acp216'").Scan(&count); err != nil || count != 0 {
				t.Fatalf("incomplete rollback: %v, count %d", err, count)
			}
		}
	}
	call(http.StatusConflict)
	body["owner_principal_id"] = "human:owner"
	body["enabled"] = 0
	call(http.StatusConflict)
	body["enabled"] = 1
	call(http.StatusCreated)

	// LeanRein.Bridge.assignRole_guard, LeanRein.Bridge.assignRole_refines, LeanRein.SSOTIr.nonhuman_role
	// LeanRein.Bridge.mutateOwner_guard, LeanRein.Bridge.mutateOwner_refines, LeanRein.SSOTIr.last_owner_stays
	db := r.st.DB()
	for _, stmt := range []string{
		"UPDATE project_members SET role='owner' WHERE principal_id='bot216'",
		"INSERT OR REPLACE INTO project_members VALUES ('default','human:owner','member',2,NULL)",
	} {
		if _, err := db.Exec(stmt); err == nil {
			t.Fatal("expected rejection", stmt)
		}
	}
	var role string
	if err := db.QueryRow("SELECT role FROM project_members WHERE project_id='default' AND principal_id='bot216'").Scan(&role); err != nil || role != "reviewer" {
		t.Fatalf("unexpected peer role %q: %v", role, err)
	}
}
