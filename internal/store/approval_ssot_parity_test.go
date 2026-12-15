package store

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"testing"

	"github.com/tjm8874/LeanRein/internal/policy"
)

func TestIssue167_GuardBoundaries(t *testing.T) {
	// G10: role matrix non-bypass boundaries
	if policy.CanDecideApprovalRole("agent", "owner", "member", "tool_call") ||
		policy.CanDecideApprovalRole("human", "admin", "admin", "scm_merge") ||
		policy.CanDecideApprovalRole("human", "admin", "admin", "scm_release") ||
		policy.CanDecideApprovalRole("human", "admin", "admin", "trust_core_override") ||
		policy.CanDecideApprovalRole("human", "member", "admin", "tool_call") ||
		!policy.CanDecideApprovalRole("human", "owner", "admin", "scm_release") {
		t.Fatal("G10_APPROVAL_ROLE_GUARD_BROKEN")
	}

	// G11: delegated policy & interactive biometric boundaries
	if policy.CanAuthorizeApprovalDelegated("delegated_policy", "scm_release", "delegated_policy", "merge_and_release", "external", true, true) ||
		policy.CanAuthorizeApprovalDelegated("delegated_policy", "scm_release", "delegated_policy", "merge_only", "none", true, true) ||
		policy.CanAuthorizeApprovalDelegated("delegated_policy", "scm_release", "delegated_policy", "merge_and_release", "none", true, false) ||
		policy.CanAuthorizeApprovalDelegated("delegated_policy", "tool_call", "delegated_policy", "merge_and_release", "none", true, true) ||
		!policy.CanAuthorizeApprovalDelegated("delegated_policy", "scm_release", "delegated_policy", "merge_and_release", "repo_pinned", true, true) {
		t.Fatal("G11_APPROVAL_DELEGATED_GUARD_BROKEN")
	}

	if policy.CanAuthorizeApprovalInteractive("approved", "interactive", "tool_call", "session_token", 7500, true, true, true, 16, true) ||
		policy.CanAuthorizeApprovalInteractive("approved", "interactive", "trust_core_override", "hardware_biometric", 9500, true, true, true, 16, true) ||
		policy.CanAuthorizeApprovalInteractive("approved", "interactive", "tool_call", "hardware_biometric", 7500, true, true, false, 15, true) ||
		!policy.CanAuthorizeApprovalInteractive("approved", "interactive", "tool_call", "hardware_biometric", 7500, true, true, false, 16, true) ||
		!policy.CanAuthorizeApprovalInteractive("approved", "interactive", "trust_core_override", "hardware_biometric_visual_diff", 9500, true, true, true, 16, true) {
		t.Fatal("G11_APPROVAL_INTERACTIVE_GUARD_BROKEN")
	}
}

func TestIssue167_LeanGoSQLiteApprovalParity(t *testing.T) {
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

	must("INSERT INTO principals VALUES ('human:admin','human','Admin',NULL,'loopback',1)")
	must("INSERT INTO principals VALUES ('human:member','human','Member',NULL,'loopback',1)")
	must("INSERT INTO principals VALUES ('human:outsider','human','Outsider',NULL,'loopback',1)")
	must("INSERT INTO peer_connectors(connector_id,vendor,transport,auth_kind,credential_ref,model_family,trust_zone,tos_review_ref,enabled,created_at) VALUES ('pc-bot','test','local','none_loopback','ref','local','loopback','tos',1,1)")
	must("INSERT INTO principals VALUES ('agent:bot','ai_peer','Bot','pc-bot','loopback',1)")
	must("INSERT INTO principals VALUES ('sys:cron','system','Sys',NULL,'loopback',1)")
	must("INSERT INTO project_members(project_id,principal_id,role,joined_at) VALUES ('p','human:admin','admin',1)")
	must("INSERT INTO project_members(project_id,principal_id,role,joined_at) VALUES ('p','human:member','member',1)")
	must("INSERT INTO project_members(project_id,principal_id,role,joined_at) VALUES ('p','agent:bot','member',1)")
	must("INSERT INTO project_members(project_id,principal_id,role,joined_at) VALUES ('p','sys:cron','member',1)")

	for _, tc := range []string{"none", "repo_pinned", "external"} {
		tainted := 0
		if tc != "none" {
			tainted = 1
		}
		must(`INSERT INTO runs(run_id,session_id,requester_principal_id,billing_project_id,idempotency_key,request_sha256,profile_id,profile_version,tainted,taint_class,status,started_at)
			VALUES (?,'sess-p','human:owner','p',?,'sha','default',1,?,?,'queued',1)`, "run-"+tc, "ik-"+tc, tainted, tc)
	}

	var lines []string
	var results []bool
	addOracle := func(vec string, goOK bool) {
		lines = append(lines, vec)
		results = append(results, goOK)
	}

	// 1. Role matrix parity (Lean <-> Go <-> SQLite INSERT & UPDATE)
	actors := []struct {
		id, kind, role string
	}{
		{"human:owner", "human", "owner"},
		{"human:admin", "human", "admin"},
		{"human:member", "human", "member"},
		{"human:outsider", "human", ""},
		{"agent:bot", "ai_peer", "member"},
		{"sys:cron", "system", "member"},
	}
	seq := 0
	for _, a := range actors {
		for _, reqRole := range []string{"owner", "admin", "member"} {
			for _, scope := range []string{"tool_call", "scm_issue", "scm_merge", "scm_release", "trust_core_override"} {
				risk := 1000
				if scope == "scm_merge" || scope == "scm_release" {
					risk = 8000
				} else if scope == "trust_core_override" {
					risk = 9500
				}
				goOK := policy.CanDecideApprovalRole(a.kind, a.role, reqRole, scope)
				addOracle(fmt.Sprintf("role|%s|%s|%s|%s", a.kind, a.role, reqRole, scope), goOK)

				seq++
				aid := fmt.Sprintf("ap-r-ins-%d", seq)
				_, err := db.Exec(`INSERT INTO approvals(
					approval_id,project_id,run_id,run_id_audit,requested_by_principal,required_role,action_scope,
					decision_mode,tool_name,side_effect_class,target_resource,canonical_args_hash,command_preview,
					summary_sha256,risk_score_bps,idle_expires_at,hard_expires_at,status,decided_by_principal,decided_at)
				VALUES (?,'p',NULL,'r','human:owner',?,?,'interactive','t','write_external','res','h','p','s',?,9999999998,9999999999,'rejected',?,10)`,
					aid, reqRole, scope, risk, a.id)
				if err == nil {
					t.Fatal("direct role decision bypassed pending")
				}
				must("DELETE FROM approvals WHERE approval_id=?", aid)

				uid := fmt.Sprintf("ap-r-upd-%d", seq)
				must(`INSERT INTO approvals(
					approval_id,project_id,run_id,run_id_audit,requested_by_principal,required_role,action_scope,
					decision_mode,tool_name,side_effect_class,target_resource,canonical_args_hash,command_preview,
					summary_sha256,risk_score_bps,idle_expires_at,hard_expires_at,status)
				VALUES (?,'p',NULL,'r','human:owner',?,?,'interactive','t','write_external','res','h','p','s',?,9999999998,9999999999,'pending')`,
					uid, reqRole, scope, risk)
				_, err = db.Exec(`UPDATE approvals SET status='rejected', decided_by_principal=?, decided_at=10 WHERE approval_id=?`, a.id, uid)
				if (err == nil) != goOK {
					t.Fatalf("role UPDATE mismatch (%s/%s/%s/%s): go=%t sqlErr=%v", a.kind, a.role, reqRole, scope, goOK, err)
				}
				must("DELETE FROM approvals WHERE approval_id=?", uid)
			}
		}
	}

	// 2. Interactive approval parity (Lean <-> Go <-> SQLite INSERT & UPDATE)
	for _, scope := range []string{"tool_call", "scm_merge", "trust_core_override"} {
		risks := []int{7499, 7500}
		if scope == "scm_merge" {
			risks = []int{7500}
		} else if scope == "trust_core_override" {
			risks = []int{9500}
		}
		for _, risk := range risks {
			for _, aa := range []string{"session_token", "hardware_biometric", "hardware_biometric_visual_diff"} {
				for _, devOwned := range []bool{true, false} {
					for _, bioCap := range []bool{true, false} {
						for _, visCap := range []bool{true, false} {
							for _, proofLen := range []int{15, 16} {
								for _, chValid := range []bool{true, false} {
									goOK := policy.CanAuthorizeApprovalInteractive("approved", "interactive", scope, aa, risk, devOwned, bioCap, visCap, proofLen, chValid)
									addOracle(fmt.Sprintf("interactive|approved|interactive|%s|%s|%t|%t|%t|%t|%t|%t",
										scope, aa, risk >= policy.HighRiskBiometricBps, devOwned, bioCap, visCap, proofLen >= policy.MinAssuranceProofLen, chValid), goOK)

									seq++
									devID := fmt.Sprintf("dev-%d", seq)
									devOwner := "human:owner"
									if !devOwned {
										devOwner = "human:admin"
									}
									bioInt, visInt := 0, 0
									if bioCap {
										bioInt = 1
									}
									if visCap {
										visInt = 1
									}
									must(`INSERT INTO paired_devices VALUES (?,?,'smartphone_pwa','Dev','pem',?,?,0,'active',1,NULL)`,
										devID, devOwner, bioInt, visInt)

									aid := fmt.Sprintf("ap-i-%d", seq)
									var chArg any
									if chValid {
										chID := fmt.Sprintf("ch-%d", seq)
										must(`INSERT INTO approval_challenges VALUES (?,?, 'p', ?, ?, 'res', 'h', 's', 1, 9999999999, NULL)`,
											chID, aid, devID, scope)
										chArg = chID
									}
									proof := strings.Repeat("a", proofLen)

									must(`INSERT INTO approvals(
										approval_id,project_id,run_id,run_id_audit,requested_by_principal,required_role,action_scope,
										decision_mode,tool_name,side_effect_class,target_resource,canonical_args_hash,command_preview,
										summary_sha256,risk_score_bps,idle_expires_at,hard_expires_at,status,approved_via_device_id,
										challenge_id,assurance_proof_sha256,auth_assurance,decided_by_principal,decided_at)
									VALUES (?,'p',NULL,'r','human:owner','owner',?,'interactive','t','write_external','res','h','p','s',?,9999999998,9999999999,'pending',NULL,NULL,NULL,NULL,NULL,NULL)`,
										aid, scope, risk)
									_, err := db.Exec(`UPDATE approvals SET status='approved',approved_via_device_id=?,challenge_id=?,assurance_proof_sha256=?,auth_assurance=?,decided_by_principal='human:owner',decided_at=10 WHERE approval_id=?`, devID, chArg, proof, aa, aid)
									if (err == nil) != goOK {
										t.Fatalf("interactive UPDATE mismatch (scope=%s risk=%d aa=%s dev=%t bio=%t vis=%t plen=%d ch=%t): go=%t sqlErr=%v",
											scope, risk, aa, devOwned, bioCap, visCap, proofLen, chValid, goOK, err)
									}
									must("DELETE FROM approvals WHERE approval_id=?", aid)
									must("DELETE FROM approval_challenges WHERE target_approval_id=?", aid)
									must("DELETE FROM paired_devices WHERE device_id=?", devID)
								}
							}
						}
					}
				}
			}
		}
	}

	// 3. Delegated policy parity (Lean <-> Go <-> SQLite INSERT & UPDATE)
	for _, scope := range []string{"tool_call", "scm_issue", "scm_pr", "scm_merge", "scm_release"} {
		risk := 1000
		if scope == "scm_merge" || scope == "scm_release" {
			risk = 8000
		}
		for _, aa := range []string{"delegated_policy", "session_token"} {
			for _, allowedActions := range []string{"merge_only", "merge_and_release"} {
				for _, polActive := range []bool{true, false} {
					for _, runTaint := range []string{"", "none", "repo_pinned", "external"} {
						hasRun := runTaint != ""
						goOK := policy.CanAuthorizeApprovalDelegated("delegated_policy", scope, aa, allowedActions, runTaint, polActive, hasRun)
						addOracle(fmt.Sprintf("delegated|delegated_policy|%s|%s|%s|%s|%t|%t",
							scope, aa, allowedActions, runTaint, polActive, hasRun), goOK)

						seq++
						polID := fmt.Sprintf("mp-%d", seq)
						revoked := 0
						if !polActive {
							revoked = 1
						}
						must(`INSERT INTO merge_policies(policy_id,project_id,path_globs_json,touches_trust_core,max_diff_lines,allowed_actions,required_gates_version,min_distinct_model_families,approved_by_principal,revoked,created_at,expires_at)
							VALUES (?,'p','["*"]',0,300,?,'1.0',2,'human:owner',?,1,100000)`, polID, allowedActions, revoked)

						var runArg any
						if hasRun {
							runArg = "run-" + runTaint
						}
						aid := fmt.Sprintf("ap-d-ins-%d", seq)
						_, err := db.Exec(`INSERT INTO approvals(
							approval_id,project_id,run_id,run_id_audit,requested_by_principal,required_role,action_scope,
							decision_mode,merge_policy_id,tool_name,side_effect_class,target_resource,canonical_args_hash,command_preview,
							summary_sha256,risk_score_bps,idle_expires_at,hard_expires_at,status,auth_assurance,decided_by_principal,decided_at)
						VALUES (?,'p',?,COALESCE(?,'manual'),'human:owner','owner',?,'delegated_policy',?,'t','write_external','res','h','p','s',?,9999999998,9999999999,'approved',?,'human:owner',10)`,
							aid, runArg, runArg, scope, polID, risk, aa)
						if err == nil {
							t.Fatal("direct delegated decision bypassed pending")
						}
						must("DELETE FROM approvals WHERE approval_id=?", aid)

						uid := fmt.Sprintf("ap-d-upd-%d", seq)
						must(`INSERT INTO approvals(
							approval_id,project_id,run_id,run_id_audit,requested_by_principal,required_role,action_scope,
							decision_mode,merge_policy_id,tool_name,side_effect_class,target_resource,canonical_args_hash,command_preview,
							summary_sha256,risk_score_bps,idle_expires_at,hard_expires_at,status)
						VALUES (?,'p',?,COALESCE(?,'manual'),'human:owner','owner',?,'delegated_policy',?,'t','write_external','res','h','p','s',?,9999999998,9999999999,'pending')`,
							uid, runArg, runArg, scope, polID, risk)
						_, err = db.Exec(`UPDATE approvals SET status='approved', auth_assurance=?, decided_by_principal='human:owner', decided_at=10 WHERE approval_id=?`, aa, uid)
						if (err == nil) != goOK {
							t.Fatalf("delegated UPDATE mismatch (scope=%s aa=%s act=%s active=%t taint=%q): go=%t sqlErr=%v",
								scope, aa, allowedActions, polActive, runTaint, goOK, err)
						}
						must("DELETE FROM approvals WHERE approval_id=?", uid)
						must("DELETE FROM merge_policies WHERE policy_id=?", polID)
					}
				}
			}
		}
	}

	// Verify Lean oracle agrees on every single vector
	cmd := exec.Command("../../spec/.lake/build/bin/leanrein-oracle", "approval-batch")
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n"))
	raw, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("leanrein-oracle approval-batch failed: %v\n%s", err, string(raw))
	}
	answers := strings.Fields(string(raw))
	if len(answers) != len(lines) {
		t.Fatalf("incomplete Lean approval-batch output: got %d want %d", len(answers), len(lines))
	}
	for i, ans := range answers {
		if ans != fmt.Sprint(results[i]) {
			t.Fatalf("Lean vs Go/SQLite mismatch on %s: lean=%s go_sqlite=%t", lines[i], ans, results[i])
		}
	}
	t.Logf("%d approval SSOT vectors agree 3-way (Lean <-> Go <-> SQLite)", len(lines))
}
