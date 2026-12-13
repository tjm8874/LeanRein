package store

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"testing"

	"github.com/tjm8874/LeanRein/internal/policy"
)

func TestIssue174_GuardBoundaries(t *testing.T) {
	if !policy.CanAllowExternalSpaceEgress("cloud_allowed", "allowlisted") ||
		!policy.CanAllowExternalSpaceEgress("cloud_allowed", "standard") ||
		policy.CanAllowExternalSpaceEgress("cloud_allowed", "none") ||
		policy.CanAllowExternalSpaceEgress("loopback_only", "standard") ||
		policy.CanAllowExternalSpaceEgress("trusted_lan_only", "allowlisted") {
		t.Fatal("G17_SPACE_MEMBER_GUARD_BROKEN")
	}
	if policy.CanJoinSpaceMember(false, "loopback", "local", "cloud_allowed", "standard", "none") ||
		policy.CanJoinSpaceMember(true, "external_cloud", "vendor_api", "loopback_only", "standard", "none") ||
		policy.CanJoinSpaceMember(true, "external_cloud", "vendor_api", "cloud_allowed", "none", "none") ||
		policy.CanJoinSpaceMember(true, "external_cloud", "vendor_api", "cloud_allowed", "standard", "workspace_worktree") ||
		policy.CanJoinSpaceMember(true, "loopback", "official_harness_acp", "cloud_allowed", "standard", "workspace_worktree") ||
		!policy.CanJoinSpaceMember(true, "external_cloud", "vendor_api", "cloud_allowed", "allowlisted", "none") ||
		!policy.CanJoinSpaceMember(true, "loopback", "local", "loopback_only", "none", "workspace_worktree") {
		t.Fatal("G17_SPACE_MEMBER_GUARD_BROKEN")
	}
}

func TestIssue174_LeanGoSQLiteSpaceParity(t *testing.T) {
	ctx := context.Background()
	st, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.BootstrapProject(ctx, BootstrapParams{ProjectID: "p", RootPath: t.TempDir()}); err != nil {
		t.Fatal(err)
	}
	db := st.DB()
	must := func(q string, args ...any) {
		t.Helper()
		if _, e := db.Exec(q, args...); e != nil {
			t.Fatalf("%s: %v", q, e)
		}
	}
	must("INSERT INTO peer_connectors(connector_id,vendor,transport,auth_kind,credential_ref,model_family,trust_zone,tos_review_ref,enabled,created_at) VALUES ('pc-loc','t','local','none_loopback','r','l','loopback','tos',1,1)")
	must("INSERT INTO peer_connectors(connector_id,vendor,transport,auth_kind,credential_ref,model_family,trust_zone,tos_review_ref,enabled,created_at) VALUES ('pc-lan','t','local','mtls','r','l','trusted_lan','tos',1,1)")
	must("INSERT INTO peer_connectors(connector_id,vendor,transport,auth_kind,credential_ref,model_family,trust_zone,tos_review_ref,enabled,created_at) VALUES ('pc-api','t','vendor_api','api_key','r','g','external_cloud','tos',1,1)")
	must("INSERT INTO peer_connectors(connector_id,vendor,transport,auth_kind,credential_ref,owner_principal_id,model_family,trust_zone,tos_review_ref,enabled,created_at) VALUES ('pc-acp','t','official_harness_acp','vendor_cli_login','r','human:owner','c','external_cloud','tos',1,1)")
	must("INSERT INTO principals VALUES ('agent:p-loc','ai_peer','Loc','pc-loc','loopback',1)")
	must("INSERT INTO principals VALUES ('agent:p-lan','ai_peer','Lan','pc-lan','trusted_lan',1)")
	must("INSERT INTO principals VALUES ('agent:p-api','ai_peer','Api','pc-api','external_cloud',1)")
	must("INSERT INTO principals VALUES ('agent:p-acp','ai_peer','Acp','pc-acp','external_cloud',1)")
	must("INSERT INTO principals VALUES ('agent:p-out','ai_peer','Out','pc-loc','loopback',1)")
	for _, pid := range []string{"agent:p-loc", "agent:p-lan", "agent:p-api", "agent:p-acp"} {
		must("INSERT INTO project_members(project_id,principal_id,role,joined_at) VALUES ('p',?,'member',1)", pid)
	}

	var lines []string
	var results []bool
	add := func(vec string, ok bool) {
		lines = append(lines, vec)
		results = append(results, ok)
	}

	infs := []string{"loopback_only", "trusted_lan_only", "cloud_allowed"}
	chans := []string{"none", "allowlisted", "standard"}
	for _, inf := range infs {
		for _, ch := range chans {
			goOK := policy.CanAllowExternalSpaceEgress(inf, ch)
			add(fmt.Sprintf("egress|%s|%s", inf, ch), goOK)
		}
	}

	actors := []struct {
		id     string
		active bool
		tz, tr string
	}{
		{"agent:p-loc", true, "loopback", "local"},
		{"agent:p-lan", true, "trusted_lan", "local"},
		{"agent:p-api", true, "external_cloud", "vendor_api"},
		{"agent:p-acp", true, "external_cloud", "official_harness_acp"},
		{"agent:p-out", false, "loopback", "local"},
	}
	must("DELETE FROM space_members WHERE session_id='sess-p' AND principal_id='agent:local-qwen4'")
	for _, inf := range infs {
		for _, ch := range chans {
			must("UPDATE projects SET inference_egress=?, channel_connector_egress=? WHERE id='p'", inf, ch)
			for _, a := range actors {
				for _, ed := range []string{"none", "workspace_worktree"} {
					role := "reviewer"
					if ed == "workspace_worktree" {
						role = "lead_editor"
					}
					goOK := policy.CanJoinSpaceMember(a.active, a.tz, a.tr, inf, ch, ed)
					add(fmt.Sprintf("join|%t|%s|%s|%s|%s|%s", a.active, a.tz, a.tr, inf, ch, ed), goOK)
					_, err := db.Exec(`INSERT INTO space_members(session_id,project_id,principal_id,collab_role,editor_mode,consent_external_ai,joined_at) VALUES ('sess-p','p',?,?,?,1,1)`, a.id, role, ed)
					if (err == nil) != goOK {
						t.Fatalf("space_members INSERT mismatch (%s inf=%s ch=%s ed=%s): go=%t sqlErr=%v", a.id, inf, ch, ed, goOK, err)
					}
					if err == nil {
						must("DELETE FROM space_members WHERE session_id='sess-p' AND principal_id=?", a.id)
					}
				}
			}
		}
	}

	// Verify cascade/eviction/consent triggers (#174)
	must("UPDATE projects SET inference_egress='cloud_allowed', channel_connector_egress='standard' WHERE id='p'")
	must("INSERT INTO space_members VALUES ('sess-p','p','agent:p-api','reviewer','none',1,1)")
	must("INSERT INTO space_members VALUES ('sess-p','p','agent:p-loc','reviewer','none',1,1)")
	must("INSERT INTO runs(run_id,session_id,requester_principal_id,billing_project_id,idempotency_key,request_sha256,profile_id,profile_version,tainted,taint_class,status,started_at) VALUES ('r-sp','sess-p','human:owner','p','ik-sp','sha-sp','default',1,0,'none','running',1)")
	must("INSERT INTO external_effects(effect_id,project_id,run_id,run_id_audit,session_id_audit,connector_id,target_kind,target_ref,effect_idempotency_key,canonical_req_sha256,durable_payload_json,status,updated_at) VALUES ('e-sp1','p','r-sp','r-sp','sess-p','pc-api','peer_dispatch','agent:p-api','ik-e1','s1','{\"secret\":1}','prepared',1)")
	// 1. Consent revocation cancels prepared peer_dispatch & wipes payload
	must("UPDATE space_members SET consent_external_ai=0 WHERE session_id='sess-p' AND principal_id='agent:p-loc'")
	var st1 string
	var p1 *string
	if err := db.QueryRow("SELECT status, durable_payload_json FROM external_effects WHERE effect_id='e-sp1'").Scan(&st1, &p1); err != nil || st1 != "canceled_before_dispatch" || p1 != nil {
		t.Fatalf("consent revocation failed: status=%s payload=%v err=%v", st1, p1, err)
	}
	// 2. Egress downgrade evicts external_cloud space member
	must("UPDATE projects SET inference_egress='loopback_only' WHERE id='p'")
	var extCnt int
	_ = db.QueryRow("SELECT COUNT(*) FROM space_members WHERE session_id='sess-p' AND principal_id='agent:p-api'").Scan(&extCnt)
	if extCnt != 0 {
		t.Fatalf("egress downgrade did not evict external_cloud member: count=%d", extCnt)
	}
	// 3. Role revocation cascades space_members delete
	must("UPDATE project_members SET role='revoked' WHERE project_id='p' AND principal_id='agent:p-loc'")
	var locCnt int
	_ = db.QueryRow("SELECT COUNT(*) FROM space_members WHERE session_id='sess-p' AND principal_id='agent:p-loc'").Scan(&locCnt)
	if locCnt != 0 {
		t.Fatalf("revoke_cascades_space_members did not delete revoked member: count=%d", locCnt)
	}

	// Compare all vectors against Lean oracle `space-batch`
	cmd := exec.Command("../../spec/.lake/build/bin/leanrein-oracle", "space-batch")
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("leanrein-oracle space-batch failed: %v\n%s", err, string(out))
	}
	got := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(got) != len(results) {
		t.Fatalf("space-batch count mismatch: got %d want %d", len(got), len(results))
	}
	for i, g := range got {
		if (g == "true") != results[i] {
			t.Fatalf("Lean vs Go/SQLite mismatch on %q: lean=%s go=%t", lines[i], g, results[i])
		}
	}
}
