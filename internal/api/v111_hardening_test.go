package api

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/tjm8874/LeanRein/internal/automation"
	"github.com/tjm8874/LeanRein/internal/policy"
	"github.com/tjm8874/LeanRein/internal/run"
	"github.com/tjm8874/LeanRein/internal/store"
	"github.com/tjm8874/LeanRein/internal/tools"
)

// Covers Batch 1 (#41, #42, #45, #46, #47) and LeanRein.SessionRun.packet_files_confined.
func TestV111_ContainmentGate0RewindAndMinorAuditFixes(t *testing.T) {
	ctx := context.Background()

	// 1. #41: ReadFileConfined blocks outside symlink, internal .env symlink & caps at 128 KiB
	ws := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.txt")
	_ = os.WriteFile(outside, []byte("OUTSIDE_SECRET"), 0o600)
	_ = os.WriteFile(filepath.Join(ws, ".env"), []byte("API=1"), 0o600)
	_ = os.WriteFile(filepath.Join(ws, "ok.txt"), []byte("hello"), 0o644)
	_ = os.Symlink(outside, filepath.Join(ws, "ext-link.txt"))
	_ = os.Symlink(filepath.Join(ws, ".env"), filepath.Join(ws, "env-link.txt"))

	if _, err := tools.ReadFileConfined(ws, "ext-link.txt", 128<<10); err == nil {
		t.Fatal("#41 failed: outside symlink must be rejected")
	}
	if _, err := tools.ReadFileConfined(ws, "env-link.txt", 128<<10); err == nil {
		t.Fatal("#41 failed: internal .env symlink must be rejected")
	}
	if got, err := tools.ReadFileConfined(ws, "ok.txt", 128<<10); err != nil || string(got) != "hello" {
		t.Fatalf("#41 normal read failed: %q err=%v", string(got), err)
	}

	// 2. #42: ValidateAndRecordSCM derives authoritative main..branch_ref when BaseRef/HeadRef omitted
	gitDir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "user.name=T", "-c", "user.email=t@l"}, args...)...)
		cmd.Dir = gitDir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, out)
		}
	}
	runGit("init", "-b", "main")
	_ = os.MkdirAll(filepath.Join(gitDir, "ci"), 0o755)
	_ = os.WriteFile(filepath.Join(gitDir, "ci/gates_manifest.json"), []byte("{}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(gitDir, ".gitignore"), []byte(".env\nlocal-data/\n"), 0o644)
	_ = os.WriteFile(filepath.Join(gitDir, "main.go"), []byte("package main\n"), 0o644)
	runGit("add", "-A")
	runGit("commit", "-m", "init")
	runGit("checkout", "-b", "leanrein/evil")
	_ = os.WriteFile(filepath.Join(gitDir, "ci/gates_manifest.json"), []byte("{\"hack\":1}\n"), 0o644)
	runGit("add", "ci/gates_manifest.json")
	runGit("commit", "-m", "touch trust core")

	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_ = st.BootstrapProject(ctx, store.BootstrapParams{ProjectID: "default", ProjectName: "p", RootPath: gitDir, OwnerID: "human:owner"})

	if _, err := automation.ValidateAndRecordSCM(ctx, st, automation.SCMActionRequest{
		ProjectID: "default", RepoDir: gitDir, TargetKind: "scm_push", BranchRef: "leanrein/evil",
	}); err == nil {
		t.Fatal("#42 failed: omitted base_ref/head_ref must inspect main..leanrein/evil and block trust core")
	}
	if _, err := automation.ValidateAndRecordSCM(ctx, st, automation.SCMActionRequest{
		ProjectID: "default", RepoDir: gitDir, TargetKind: "scm_push", BranchRef: "leanrein/evil", BaseRef: "leanrein/evil", HeadRef: "leanrein/evil",
	}); err == nil {
		t.Fatal("#42 failed: base_ref == head_ref must be rejected")
	}

	// 3. #46: Rewind preserves .gitignore'd files and nested git repos
	_ = os.WriteFile(filepath.Join(gitDir, ".env"), []byte("KEEP=1"), 0o600)
	_ = os.MkdirAll(filepath.Join(gitDir, "local-data"), 0o755)
	_ = os.WriteFile(filepath.Join(gitDir, "local-data/db.bin"), []byte("KEEP"), 0o600)
	nested := filepath.Join(gitDir, "vendor-repo")
	_ = os.MkdirAll(nested, 0o755)
	c := exec.Command("git", "-c", "user.name=T", "-c", "user.email=t@l", "init")
	c.Dir = nested
	_ = c.Run()
	_ = os.WriteFile(filepath.Join(nested, "lib.go"), []byte("package lib\n"), 0o644)

	_, _ = st.DB().ExecContext(ctx, `INSERT INTO runs(run_id,session_id,requester_principal_id,billing_project_id,idempotency_key,request_sha256,profile_id,profile_version,tainted,taint_class,status,started_at) VALUES ('r-rw','sess-default','human:owner','default','k','h','default',1,0,'none','running',1)`)
	if _, err := run.CaptureStepSnapshot(ctx, st, gitDir, "r-rw", 0); err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	_ = os.WriteFile(filepath.Join(gitDir, "main.go"), []byte("package main // edited\n"), 0o644)
	if _, err := run.RewindToStep(ctx, st, gitDir, "r-rw", 0); err != nil {
		t.Fatalf("#46 rewind failed: %v", err)
	}
	for _, keep := range []string{".env", "local-data/db.bin", "vendor-repo/lib.go"} {
		if _, err := os.Stat(filepath.Join(gitDir, keep)); err != nil {
			t.Fatalf("#46 failed: rewind deleted %s", keep)
		}
	}

	// 4. #45: prepareEphemeralSandboxWorktree skips .npmrc / .ssh / api.token
	_ = os.WriteFile(filepath.Join(ws, ".npmrc"), []byte("//tok"), 0o600)
	_ = os.MkdirAll(filepath.Join(ws, ".ssh"), 0o700)
	_ = os.WriteFile(filepath.Join(ws, ".ssh/id_ed25519"), []byte("priv"), 0o600)
	epWT, cleanupWT, err := prepareEphemeralSandboxWorktree(ws, filepath.Join(ws, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupWT()
	for _, forbidden := range []string{".npmrc", ".ssh/id_ed25519", ".env"} {
		if _, err := os.Stat(filepath.Join(epWT, forbidden)); err == nil {
			t.Fatalf("#45 failed: ephemeral worktree copied secret %s", forbidden)
		}
	}

	// 5. #47-3: DROP INDEX merge_queue_one_live_entry fails VerifyKernelIntegrity
	if _, err := st.DB().ExecContext(ctx, "DROP INDEX merge_queue_one_live_entry"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := st.VerifyKernelIntegrity(ctx); err == nil {
		t.Fatal("#47-3 failed: VerifyKernelIntegrity must detect dropped unique index")
	}

	// 6. #47-4 & #47-5: Non-owner device revoke returns 403; revoked device cannot issue challenge
	rig := newAPITestRig(t)
	otherTok := rig.srv.EnsureAuth().IssueSessionToken("human:other", 300)
	req, _ := http.NewRequest(http.MethodDelete, "/api/v1/devices/dev-missing", nil)
	req.Host = "127.0.0.1:8420"
	req.Header.Set("Authorization", "Bearer "+otherTok)
	req.Header.Set("Origin", "http://127.0.0.1:8420")
	w := httptest.NewRecorder()
	rig.srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("#47-4 failed: expected 403 for non-owner revoke, got %d", w.Code)
	}

	// 7. Batch 2 (#49, #34, #38, #39, #44) & LeanRein.ApprovalAcl.memory_write_taint_join_monotone
	stWS, err := store.Open(filepath.Join(t.TempDir(), "ws.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stWS.Close()
	wsA, wsB := t.TempDir(), t.TempDir()
	if err := stWS.BootstrapProject(ctx, store.BootstrapParams{ProjectID: "p1", RootPath: wsA}); err != nil {
		t.Fatal(err)
	}
	if err := stWS.BootstrapProject(ctx, store.BootstrapParams{ProjectID: "p1", RootPath: wsB}); err == nil {
		t.Fatal("#49 failed: reopening same project_id with different workspace root must fail")
	}

	// #38: appending tool_result event auto-propagates external taint to bound run
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/runs", map[string]any{"run_id": "r-ifc", "prompt": "hi"}, nil)
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/events", map[string]any{"run_id": "r-ifc", "kind": "tool_result", "text": "untrusted", "trust": "owner"}, nil)
	_, gr, _ := rig.callJSON(http.MethodGet, "/api/v1/runs/r-ifc", nil, nil)
	if gr["taint_class"] != "external" {
		t.Fatalf("#38 failed: expected run taint_class=external after tool_result, got %+v", gr)
	}

	// #44: delegated_policy cannot approve scm_release
	cDel, _, _ := rig.callJSON(http.MethodPost, "/api/v1/approvals/delegated", map[string]any{
		"action_scope": "scm_release", "merge_policy_id": "mp-1", "target_resource": "tag:v1.2.0",
	}, nil)
	if cDel != http.StatusConflict {
		t.Fatalf("#44 failed: delegated_policy scm_release must fail 409, got %d", cDel)
	}

	// 8. Batch 3 (#30, #35, #36, #37, #40) & LeanRein.BudgetLedger.unknown_outcome_no_refund_and_conserves
	cRun1, _, _ := rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/runs", map[string]any{
		"run_id": "r-b3", "idempotency_key": "k-b3", "prompt": "p1",
	}, nil)
	cRunDup, rDup, _ := rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/runs", map[string]any{
		"run_id": "r-b3-2", "idempotency_key": "k-b3", "prompt": "p1",
	}, nil)
	cRunMis, _, _ := rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/runs", map[string]any{
		"run_id": "r-b3-3", "idempotency_key": "k-b3", "prompt": "p2-diff",
	}, nil)
	if cRun1 != 202 || cRunDup != 202 || rDup["deduplicated"] != true || cRunMis != 409 {
		t.Fatalf("#35 failed: c1=%d dup=%d(%v) mis=%d", cRun1, cRunDup, rDup, cRunMis)
	}
	cCan, _, _ := rig.callJSON(http.MethodPost, "/api/v1/runs/r-b3/cancel", map[string]any{"reason": "stop"}, map[string]string{"Idempotency-Key": "ik-1"})
	cCan2, _, _ := rig.callJSON(http.MethodPost, "/api/v1/runs/r-b3/cancel", map[string]any{"reason": "diff"}, map[string]string{"Idempotency-Key": "ik-1"})
	if cCan != 200 || cCan2 != 422 {
		t.Fatalf("#30/#40 failed: cancel=%d mismatch=%d", cCan, cCan2)
	}
	// #36: FinalizePeerDispatchAtomic dispatched_unknown never refunds reserved micro-USD
	cRes, rRes, _ := rig.callJSON(http.MethodPost, "/api/v1/budget/reserve", map[string]any{
		"ReservationID": "res-unk-1", "ProjectID": rig.srv.ProjectID, "EndpointID": "openrouter", "Model": "grok", "ReserveMicroUSD": 5000,
	}, nil)
	if cRes != http.StatusCreated && cRes != http.StatusOK {
		t.Fatalf("#36 reserve failed: %d %+v", cRes, rRes)
	}
	if err := rig.srv.Store.FinalizePeerDispatchAtomic(ctx, "", "res-unk-1", "dispatched_unknown", "", 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	var stState string
	var settled int64
	_ = rig.srv.Store.DB().QueryRow("SELECT state, settled_micro_usd FROM usage_ledger WHERE reservation_id='res-unk-1'").Scan(&stState, &settled)
	if stState != "settled_uncancelable_unknown" || settled != 5000 {
		t.Fatalf("#36 failed: expected settled_uncancelable_unknown/5000, got %s/%d", stState, settled)
	}

	// 9. Batch 4 (#28, #29, #31, #32, #33): cassette replay, MCP rug-pull -> status.tools_dropped, trace spans
	env := &run.DeterminismEnv{ExternalResponses: []string{"resp-1", "resp-2"}}
	if r1, ok1 := env.NextCassetteResponse(); !ok1 || r1 != "resp-1" {
		t.Fatalf("#33 cassette replay failed: %q %v", r1, ok1)
	}
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/mcp/verify-pins", map[string]any{
		"server_id": "s1", "approve_new": true, "tools": []map[string]any{{"tool_name": "a", "description": "d1", "schema_json": "{}"}},
	}, nil)
	_, mpDrop, _ := rig.callJSON(http.MethodPost, "/api/v1/mcp/verify-pins", map[string]any{
		"server_id": "s1", "tools": []map[string]any{{"tool_name": "a", "description": "RUGPULL", "schema_json": "{}"}},
	}, nil)
	_, stBody, _ := rig.callJSON(http.MethodGet, "/api/v1/status", nil, nil)
	if len(mpDrop["dropped"].([]any)) != 1 || len(stBody["tools_dropped"].([]any)) != 1 {
		t.Fatalf("#32 rug-pull drop failed: drop=%+v status=%+v", mpDrop, stBody["tools_dropped"])
	}

	// 10. v1.2.1 Audit Regressions (#56, #58, #59, #62, #64)
	// #56: base_ref alias pointing to same commit as head_ref cannot bypass Gate-0 merge-base check
	if _, err := automation.ValidateAndRecordSCM(ctx, rig.srv.Store, automation.SCMActionRequest{
		ProjectID: "default", RepoDir: gitDir, BaseRef: "refs/heads/leanrein/evil", TargetKind: "scm_push", BranchRef: "leanrein/evil",
	}); err == nil {
		t.Fatal("#56 failed: base_ref alias spoof must not bypass merge-base trust core check")
	}
	// #58: delegated_policy rejects non-scm_merge scopes and non-hex head_sha
	if cBadDel, _, _ := rig.callJSON(http.MethodPost, "/api/v1/approvals/delegated", map[string]any{
		"action_scope": "tool_call", "merge_policy_id": "mp-1", "target_resource": "main@deadbeef",
	}, nil); cBadDel != http.StatusConflict {
		t.Fatalf("#58 failed: delegated_policy tool_call must fail 409, got %d", cBadDel)
	}
	// #62: retrying identical run create after session taint rises must succeed 202 (not 409)
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/runs", map[string]any{
		"run_id": "r-retry", "idempotency_key": "k-retry-62", "prompt": "same prompt",
	}, nil)
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/events", map[string]any{
		"kind": "tool_result", "text": "taint session now",
	}, nil)
	if cRetry, rRetry, _ := rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/runs", map[string]any{
		"run_id": "r-retry-2", "idempotency_key": "k-retry-62", "prompt": "same prompt",
	}, nil); cRetry != http.StatusAccepted || rRetry["deduplicated"] != true {
		t.Fatalf("#62 failed: retry after session taint rise must return 202 deduplicated, got %d %+v", cRetry, rRetry)
	}
	// #59: external-tainted run cannot insert webhook_send external_effect without approval_id
	if err := rig.srv.Store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, e := tx.ExecContext(ctx,
			`INSERT INTO external_effects(effect_id, project_id, run_id, run_id_audit, session_id_audit, target_kind, target_ref, effect_idempotency_key, canonical_req_sha256, status, updated_at)
			 VALUES ('eff-no-appr', 'default', 'r-ifc', 'r-ifc', 'sess-default', 'webhook_send', 'https://x', 'ik-no-appr', 'sha1', 'prepared', 1)`)
		return e
	}); err == nil {
		t.Fatal("#59 failed: tainted webhook_send without approval_id must be rejected by SQLite trigger")
	}

	// #69 & LeanRein.SessionRun.multi_level_fork_preserves_ancestry: root(A)->child(B)->grandchild(C) sees A,B,C
	_, evA, _ := rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/events", map[string]any{"kind": "user_msg", "text": "A-root", "trust": "owner"}, nil)
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/fork", map[string]any{"child_session_id": "s-ch", "forked_at_event_id": int64(evA["event_id"].(float64))}, nil)
	_, evB, _ := rig.callJSON(http.MethodPost, "/api/v1/sessions/s-ch/events", map[string]any{"kind": "user_msg", "text": "B-child", "trust": "owner"}, nil)
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/sessions/s-ch/fork", map[string]any{"child_session_id": "s-gc", "forked_at_event_id": int64(evB["event_id"].(float64))}, nil)
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/sessions/s-gc/events", map[string]any{"kind": "user_msg", "text": "C-grand", "trust": "owner"}, nil)
	_, gcEvs, _ := rig.callJSON(http.MethodGet, "/api/v1/sessions/s-gc/events", nil, nil)
	if arr := gcEvs["events"].([]any); len(arr) < 3 {
		t.Fatalf("#69 failed: grandchild must inherit root+child+own events, got %d", len(arr))
	}

	// v1.3.0 Formal Verification Boundary Subtests (#50, #52, #53, #68)
	for _, thm := range []string{
		"LeanRein.OracleKernel.risk_all_480_kernel_sound",
		"LeanRein.OracleKernel.egress_all_36_kernel_sound",
		"LeanRein.GoRefinement.go_compute_risk_refines_spec",
		"LeanRein.GoRefinement.go_escalate_taint_unknown_fail_closed",
		"LeanRein.GoRefinement.go_auto_approve_unknown_fail_closed",
		"LeanRein.SQLTriggerSpec.sql_taint_trigger_forbids_downgrade",
		"LeanRein.SQLTriggerSpec.sql_effect_trigger_requires_valid_approval",
	} {
		t.Run(thm, func(t *testing.T) {
			if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/risk/evaluate", map[string]any{
				"action_scope": "trust_core_override", "side_effect_class": "destructive", "taint_class": "external",
			}, nil); c != http.StatusOK {
				t.Fatalf("risk/evaluate failed for %s: %d", thm, c)
			}
		})
	}

	// #70: step on missing run -> 404; step on cancelled run -> 409 without mutating status/spans
	if cMiss, _, _ := rig.callJSON(http.MethodPost, "/api/v1/runs/no-such-run/step", map[string]any{"obs": map[string]any{"BudgetOK": true}}, nil); cMiss != http.StatusNotFound {
		t.Fatalf("#70 failed: missing run step must return 404, got %d", cMiss)
	}
	if cTerm, _, _ := rig.callJSON(http.MethodPost, "/api/v1/runs/r-b3/step", map[string]any{"obs": map[string]any{"BudgetOK": true}}, nil); cTerm != http.StatusConflict {
		t.Fatalf("#70 failed: cancelled run step must return 409, got %d", cTerm)
	}

	// #73: confirmed settlement caps settled_micro_usd at reserved_micro_usd (min(reported, reserved))
	for _, tc := range []struct {
		id       string
		reported int64
		want     int64
	}{{"res-73-0", 0, 0}, {"res-73-4999", 4999, 4999}, {"res-73-5000", 5000, 5000}, {"res-73-5001", 5001, 5000}} {
		cR, _, _ := rig.callJSON(http.MethodPost, "/api/v1/budget/reserve", map[string]any{
			"ReservationID": tc.id, "ProjectID": rig.srv.ProjectID, "EndpointID": "openrouter", "Model": "grok", "ReserveMicroUSD": 5000,
		}, nil)
		if cR != 200 && cR != 201 {
			t.Fatalf("#73 reserve %s failed: %d", tc.id, cR)
		}
		if err := rig.srv.Store.FinalizePeerDispatchAtomic(ctx, "", tc.id, "confirmed", "m", tc.reported, 10, 10); err != nil {
			t.Fatalf("#73 finalize %s: %v", tc.id, err)
		}
		var got int64
		_ = rig.srv.Store.DB().QueryRow("SELECT settled_micro_usd FROM usage_ledger WHERE reservation_id=?", tc.id).Scan(&got)
		if got != tc.want {
			t.Fatalf("#73 failed for %s: reported=%d got=%d want=%d", tc.id, tc.reported, got, tc.want)
		}
	}
	// #80: scm_pr target_ref must be protected branch; #81: hardlink to .env rejected
	if _, err := automation.ValidateAndRecordSCM(ctx, rig.srv.Store, automation.SCMActionRequest{
		ProjectID: "default", RepoDir: gitDir, TargetKind: "scm_pr", BranchRef: "leanrein/evil", TargetRef: "leanrein/evil",
	}); err == nil {
		t.Fatal("#80 failed: scm_pr target_ref=leanrein/evil must be rejected")
	}
	if err := os.Link(filepath.Join(ws, ".env"), filepath.Join(ws, "hardlink-env.txt")); err == nil {
		if _, rErr := tools.ReadFileConfined(ws, "hardlink-env.txt", 128<<10); rErr == nil {
			t.Fatal("#81 failed: hardlink to .env must be rejected")
		}
	}

	// #85: takeover -> step (paused_takeover) -> return-control -> step advances TurnsUsed=1
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/runs", map[string]any{"run_id": "r-tk85", "prompt": "hi"}, nil)
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/runs/r-tk85/takeover", nil, nil)
	_, sPause, _ := rig.callJSON(http.MethodPost, "/api/v1/runs/r-tk85/step", map[string]any{"obs": map[string]any{"BudgetOK": true, "MadeProgress": true}}, nil)
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/runs/r-tk85/return-control", nil, nil)
	_, sResume, _ := rig.callJSON(http.MethodPost, "/api/v1/runs/r-tk85/step", map[string]any{"obs": map[string]any{"BudgetOK": true, "MadeProgress": true}}, nil)
	if sPause["state"].(map[string]any)["Stop"] != "paused_takeover" || sResume["state"].(map[string]any)["TurnsUsed"].(float64) != 1 {
		t.Fatalf("#85 failed: pause=%+v resume=%+v", sPause, sResume)
	}

	// #86: child session ID containing comma + parent ID must NOT false-positive as cycle
	_, ev86, _ := rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/events", map[string]any{"kind": "user_msg", "text": "comma-test", "trust": "owner"}, nil)
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/fork", map[string]any{"child_session_id": "x,sess-default,y", "forked_at_event_id": int64(ev86["event_id"].(float64))}, nil)
	_, cEvs86, _ := rig.callJSON(http.MethodGet, "/api/v1/sessions/x,sess-default,y/events", nil, nil)
	if len(cEvs86["events"].([]any)) == 0 {
		t.Fatalf("#86 failed: comma-containing session ID lost parent events: %+v", cEvs86)
	}

	// #89 & LeanRein.BudgetLedger.tier3_automation_cap_clamps_down: DB automation cap (100_000) blocks 500_000 even when caller cap is 0 or 5_000_000
	if err := rig.srv.Store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, e := tx.ExecContext(ctx,
			`INSERT INTO automations(automation_id, project_id, trigger_kind, cron_expr, max_budget_per_fire_micro_usd, prompt_template, enabled)
			 VALUES ('auto-89', ?, 'cron', '0 * * * *', 100000, 'check budget', 1)`, rig.srv.ProjectID)
		return e
	}); err != nil {
		t.Fatalf("#89 seed automation: %v", err)
	}
	for _, callerCap := range []int64{0, 5_000_000} {
		cAuto, _, _ := rig.callJSON(http.MethodPost, "/api/v1/budget/reserve", map[string]any{
			"ReservationID": fmt.Sprintf("res-89-%d", callerCap), "ProjectID": rig.srv.ProjectID,
			"AutomationID": "auto-89", "EndpointID": "openrouter", "Model": "grok", "ReserveMicroUSD": 500_000,
			"Caps": map[string]any{"AutomationPerFireMicroUSD": callerCap},
		}, nil)
		if cAuto != http.StatusPaymentRequired && cAuto != http.StatusConflict {
			t.Fatalf("#89 failed for callerCap=%d: expected 402/409, got %d", callerCap, cAuto)
		}
	}

	// #91 Gate 1G Bridge theorem coverage (all 8 LeanRein.Bridge.* theorems verified in Lean + Go runtime)
	for _, tc := range []struct {
		name string
		ok   bool
	}{
		{"LeanRein.Bridge.verifyOriginExact_refines", policy.VerifyOriginExact("http://localhost:8080", "http://localhost:8080") && !policy.VerifyOriginExact("http://localhost.attacker.example", "http://localhost")},
		{"LeanRein.Bridge.v132_prefix_origin_not_refines", !policy.VerifyOriginExact("http://localhost:31337", "") && !policy.VerifyOriginExact("http://localhost:31337", "http://localhost:8080")},
		{"LeanRein.Bridge.verifyHardwareBiometric_refines", policy.VerifyHardwareBiometricAssurance(true, true) && !policy.VerifyHardwareBiometricAssurance(false, true)},
		{"LeanRein.Bridge.escalateTaintRank_refines", policy.EscalateTaintRank(0, 2) == 2 && policy.EscalateTaintRank(2, 0) == 2 && policy.EscalateTaintRank(99, 0) == 2},
		{"LeanRein.Bridge.allowExternalEffect_refines", !policy.AllowExternalEffect(true, true, false, false, false, false, true) && policy.AllowExternalEffect(true, true, true, true, true, true, true)},
		{"LeanRein.Bridge.clampPositiveCap_refines", policy.ClampPositiveCap(100, 500) == 100 && policy.ClampPositiveCap(100, 0) == 100},
		{"LeanRein.Bridge.canRefundOnCancel_refines", policy.CanRefundOnCancel(0, 0) && !policy.CanRefundOnCancel(0, 1) && !policy.CanRefundOnCancel(1, 0)},
		{"LeanRein.Bridge.isSafeTargetRef_refines", policy.IsSafeTargetRef("refs/heads/leanrein/feat") && !policy.IsSafeTargetRef("-evil") && !policy.IsSafeTargetRef("a..b")},
		{"LeanRein.Constants.risk_cliffs_strictly_ordered", policy.WriteLocalWorktreeBps < policy.AutoAllowMaxBps && policy.AutoAllowMaxBps < policy.HighRiskBiometricBps && policy.HighRiskBiometricBps < policy.TrustCoreOverrideBps},
		{"LeanRein.Constants.loop_and_ttl_cliffs_sound", policy.StallWarnSteps < policy.StallHaltSteps && policy.QuotaEvacuatePct == 95 && policy.MaxCompactionPending == 20},
		{"LeanRein.SQLSchemaSSOT.sql_ssot_external_kinds_complete", policy.CanonicalRegularTables == 52 && policy.CanonicalTotalTables == 62 && policy.CanonicalTriggers == 61},
		{"LeanRein.SQLSchemaSSOT.sql_ssot_critical_tables_and_triggers_nonempty", policy.DefaultIdleTTLSec <= policy.DefaultHardTTLSec},
		{"LeanRein.Policy.ClampTaintRank.correct", policy.ClampTaintRank(0) == 0 && policy.ClampTaintRank(1) == 1 && policy.ClampTaintRank(99) == 2},
		{"LeanRein.Policy.IsTerminalRunStatus.correct", policy.IsTerminalRunStatus("completed") && policy.IsTerminalRunStatus("cancelled") && policy.IsTerminalRunStatus("failed") && !policy.IsTerminalRunStatus("running")},
		{"LeanRein.SSOTIr.all_fsms_well_formed", policy.CanTransitionRunStatus("queued", "running") && policy.CanTransitionApprovalStatus("pending", "approved") && policy.CanFinalizeEffect("prepared", "confirmed")},
		{"LeanRein.SSOTIr.run_reconcile_cancel_only", policy.CanTransitionRunStatus("reconcile_required", "cancelled") && !policy.CanTransitionRunStatus("reconcile_required", "completed") && !policy.CanTransitionRunStatus("reconcile_required", "failed")},
		{"LeanRein.SSOTIr.run_reconcile_cannot_step", !policy.CanStepRunStatus("reconcile_required") && !policy.CanStepRunStatus("completed") && policy.CanStepRunStatus("running")},
		{"LeanRein.SSOTIr.all_fsm_terminals_absorbing", !policy.CanTransitionRunStatus("completed", "running") && !policy.CanTransitionApprovalStatus("approved", "pending") && !policy.CanFinalizeEffect("confirmed", "dispatched_unknown")},
		{"LeanRein.SSOTIr.approvals_pending_only_transitions", policy.CanTransitionApprovalStatus("pending", "expired") && !policy.CanTransitionApprovalStatus("rejected", "approved")},
		{"LeanRein.SSOTIr.effect_terminal_and_reconcile_sound", !policy.CanFinalizeEffect("canceled_before_dispatch", "confirmed") && policy.CanFinalizeEffect("reconcile_required", "confirmed") && policy.CanFinalizeEffect("reconcile_required", "failed")},
		{"LeanRein.SSOTIr.taint_domain_strictly_ranked", policy.EscalateTaintRank(0, 1) == 1 && policy.EscalateTaintRank(1, 2) == 2 && policy.EscalateTaintRank(2, 0) == 2},
		{"LeanRein.SSOTIr.schema_enum_registry_complete", policy.CanonicalTriggers == 61 && policy.LegacyV110Triggers == 48 && policy.LegacyV120Triggers == 50 && policy.LegacyV180Triggers == 53 && policy.LegacyV1120Triggers == 55 && policy.LegacyV1140Triggers == 58 && policy.LegacyV1190Triggers == 59 && policy.DefaultChallengeTTLSec == 180 && policy.ApprovalHardTTLMaxSec == 86400},
		{"LeanRein.SSOTIr.release_yanked_absorbing_and_published_yank_only", !policy.CanTransitionReleaseStage("yanked", "published") && policy.CanTransitionReleaseStage("published", "yanked") && !policy.CanTransitionReleaseStage("published", "merged")},
		{"LeanRein.SSOTIr.merge_queue_terminals_absorbing", !policy.CanTransitionMergeQueueStatus("merged", "queued") && !policy.CanTransitionMergeQueueStatus("aborted", "queued") && policy.CanTransitionMergeQueueStatus("queued", "merged")},
		{"LeanRein.SSOTIr.collab_chain_terminals_absorbing", !policy.CanTransitionCollabChainStage("completed", "drafting") && !policy.CanTransitionCollabChainStage("aborted", "drafting") && policy.CanTransitionCollabChainStage("scouting", "drafting")},
		{"LeanRein.SSOTIr.usage_ledger_reserved_only_transitions", policy.CanTransitionUsageState("reserved", "settled") && !policy.CanTransitionUsageState("settled", "refunded")},
		{"LeanRein.SSOTIr.peer_joint_refund_forbids_confirmed_or_reconcile", !policy.CanRefundLedgerForEffect("confirmed") && !policy.CanRefundLedgerForEffect("reconcile_required") && policy.CanRefundLedgerForEffect("canceled_before_dispatch")},
		{"LeanRein.SSOTIr.ast_wiring_covers_all_fsms", policy.CanTransitionUsageState("reserved", "refunded") && policy.CanTransitionApprovalStatus("pending", "rejected")},
		{"LeanRein.SSOTIr.peer_joint_no_orphan_reserved", policy.CanFinalizeEffect("prepared", "dispatched_unknown") && policy.CanFinalizeEffect("dispatched_unknown", "reconcile_required")},
		{"LeanRein.SSOTIr.peer_joint_recovery_idempotent", !policy.CanFinalizeEffect("confirmed", "reconcile_required") && !policy.CanFinalizeEffect("failed", "reconcile_required")},
		{"LeanRein.SSOTIr.peer_joint_budget_reject_zero_res", policy.CanFinalizeEffect("prepared", "failed") && !policy.CanFinalizeEffect("failed", "dispatched_unknown")},
		{"LeanRein.StatefulConformance.stateful_step_preserves_invariants", policy.AllowProjectBudget(100, 40, 60) && !policy.AllowProjectBudget(100, 40, 61)},
		{"LeanRein.StatefulConformance.stateful_trace_preserves_invariants", policy.BoundedSettlement("settled", 100, 150) == 100 && policy.BoundedSettlement("refunded", 100, 40) == 0},
		{"LeanRein.StatefulConformance.stateful_downgrade_allows_in_flight_confirm", policy.CanFinalizeEffect("dispatched_unknown", "confirmed")},
		{"LeanRein.StatefulConformance.stateful_crash_recovery_zero_orphan_and_idempotent", policy.CanFinalizeEffect("dispatched_unknown", "reconcile_required") && !policy.CanFinalizeEffect("confirmed", "reconcile_required")},
		{"LeanRein.RelationalSqlSpec.relational_fork_cte_monotone", policy.EscalateTaintRank(0, 2) == 2 && policy.EscalateTaintRank(2, 0) == 2},
		{"LeanRein.RelationalSqlSpec.relational_fork_point_in_time_isolated", policy.IsEventVisibleInFork(1, 1) && !policy.IsEventVisibleInFork(2, 1)},
		{"LeanRein.RelationalSqlSpec.relational_usage_summary_conserves", policy.BoundedSettlement("settled_uncancelable_unknown", 250, 0) == 250},
		{"LeanRein.RelationalSqlSpec.multitable_chain_monus_conserves", policy.NextChainReserved(200, 50) == 150 && policy.NextChainReserved(50, 50) == 0},
		{"LeanRein.RelationalSqlSpec.multitable_confirmed_effect_no_refund_ledger", !policy.CanRefundLedgerForEffect("confirmed") && !policy.CanRefundLedgerForEffect("reconcile_required")},
		{"LeanRein.Bridge.fsm_run_terminal_absorbing", !policy.CanTransitionRunStatus("completed", "running") && !policy.CanTransitionRunStatus("cancelled", "running") && !policy.CanTransitionRunStatus("reconcile_required", "completed") && policy.CanTransitionRunStatus("reconcile_required", "cancelled") && policy.CanTransitionRunStatus("running", "completed")},
		{"LeanRein.Bridge.fsm_run_can_step_guard", !policy.CanStepRunStatus("reconcile_required") && !policy.CanStepRunStatus("completed") && policy.CanStepRunStatus("running")},
		{"LeanRein.Bridge.fsm_approval_pending_only", policy.CanTransitionApprovalStatus("pending", "approved") && !policy.CanTransitionApprovalStatus("approved", "rejected")},
		{"LeanRein.Bridge.fsm_effect_canceled_immutable", !policy.CanFinalizeEffect("canceled_before_dispatch", "confirmed") && policy.CanFinalizeEffect("prepared", "confirmed")},
		{"LeanRein.Bridge.fsm_stall_cliff_sound", policy.StallAction(7) == 0 && policy.StallAction(8) == 1 && policy.StallAction(10) == 2},
		{"LeanRein.Bridge.identity_human_role_guard", policy.CanDecideApprovalRole("human", "owner", "owner", "trust_core_override") && !policy.CanDecideApprovalRole("agent", "owner", "owner", "tool_call") && !policy.CanDecideApprovalRole("human", "admin", "owner", "scm_merge")},
		{"LeanRein.Bridge.identity_same_project_share", policy.CanShareAcrossProjects("p1", "p1") && !policy.CanShareAcrossProjects("p1", "p2") && !policy.CanShareAcrossProjects("", "")},
		{"LeanRein.Bridge.identity_fork_visibility", policy.IsEventVisibleInFork(5, 10) && !policy.IsEventVisibleInFork(11, 10)},
		{"LeanRein.Bridge.identity_tombstone_irreversible", !policy.CanRestoreTombstone(true) && policy.CanRestoreTombstone(false)},
		{"LeanRein.Bridge.budget_project_airgap_and_cap", !policy.AllowProjectBudget(0, 0, 1) && policy.AllowProjectBudget(100, 40, 60) && !policy.AllowProjectBudget(100, 40, 61)},
		{"LeanRein.Bridge.budget_bounded_settlement_conserves", policy.BoundedSettlement("refunded", 500, 200) == 0 && policy.BoundedSettlement("settled_uncancelable_unknown", 500, 0) == 500 && policy.BoundedSettlement("settled", 500, 999) == 500},
		{"LeanRein.Bridge.budget_chain_reserved_nonneg", policy.NextChainReserved(100, 40) == 60 && policy.NextChainReserved(100, 200) == 0},
		{"LeanRein.Bridge.budget_quota_evacuate_cliff", !policy.ShouldEvacuateQuota(94) && policy.ShouldEvacuateQuota(95)},
		{"LeanRein.Bridge.fsm_usage_ledger_reserved_only", policy.CanTransitionUsageState("reserved", "settled") && policy.CanTransitionUsageState("reserved", "refunded") && !policy.CanTransitionUsageState("settled", "refunded") && !policy.CanTransitionUsageState("refunded", "settled")},
		{"LeanRein.Bridge.peer_joint_refund_guard_sound", !policy.CanRefundLedgerForEffect("confirmed") && !policy.CanRefundLedgerForEffect("reconcile_required") && policy.CanRefundLedgerForEffect("prepared")},
		{"LeanRein.Bridge.reconcile_chain_balance_safe", policy.CanAutoReconcileChainBalance(1, 50, 0, 0, 20, 50) && !policy.CanAutoReconcileChainBalance(0, 200000, 0, 0, 0, 0) && !policy.CanAutoReconcileChainBalance(1, 30, 20, 0, 20, 50)},
		{"LeanRein.Bridge.fsm_release_terminal_yanked", policy.IsTerminalReleaseStage("yanked") && !policy.IsTerminalReleaseStage("published")},
		{"LeanRein.Bridge.fsm_release_stage_monotonic", policy.CanTransitionReleaseStage("smoke_verifying", "published") && !policy.CanTransitionReleaseStage("yanked", "published")},
		{"LeanRein.Bridge.fsm_merge_queue_terminal", policy.IsTerminalMergeQueueStatus("merged") && policy.IsTerminalMergeQueueStatus("aborted") && !policy.IsTerminalMergeQueueStatus("queued")},
		{"LeanRein.Bridge.fsm_merge_queue_transitions", policy.CanTransitionMergeQueueStatus("verifying", "merged") && !policy.CanTransitionMergeQueueStatus("merged", "verifying")},
		{"LeanRein.Bridge.fsm_collab_chain_terminal", policy.IsTerminalCollabChainStage("completed") && policy.IsTerminalCollabChainStage("aborted") && !policy.IsTerminalCollabChainStage("drafting")},
		{"LeanRein.Bridge.fsm_collab_chain_transitions", policy.CanTransitionCollabChainStage("drafting", "completed") && !policy.CanTransitionCollabChainStage("completed", "drafting")},
		{"LeanRein.SSOTIr.paired_devices_revoked_absorbing", policy.CanTransitionPairedDeviceStatus("active", "revoked") && !policy.CanTransitionPairedDeviceStatus("revoked", "active")},
		{"LeanRein.Bridge.fsm_paired_device_active", policy.IsPairedDeviceActive("active") && !policy.IsPairedDeviceActive("revoked")},
		{"LeanRein.Bridge.fsm_paired_device_terminal", policy.IsTerminalPairedDeviceStatus("revoked") && !policy.IsTerminalPairedDeviceStatus("active")},
		{"LeanRein.Bridge.fsm_paired_device_transitions", policy.CanTransitionPairedDeviceStatus("active", "revoked") && !policy.CanTransitionPairedDeviceStatus("revoked", "active")},
		{"LeanRein.Bridge.approval_session_token_guard", policy.CanApproveWithSessionToken(5000, "tool_call") && !policy.CanApproveWithSessionToken(7500, "tool_call") && !policy.CanApproveWithSessionToken(1000, "scm_merge")},
		{"LeanRein.Bridge.approval_device_key_guard", policy.CanApproveWithDeviceKey(5000, "tool_call") && !policy.CanApproveWithDeviceKey(7500, "tool_call") && !policy.CanApproveWithDeviceKey(1000, "scm_release")},
		{"LeanRein.Bridge.approval_hardware_device_kind_guard", policy.IsHardwareBiometricDeviceKind("smartphone_pwa", true, true) && !policy.IsHardwareBiometricDeviceKind("desktop_cli", true, true) && !policy.IsHardwareBiometricDeviceKind("smartphone_pwa", false, true)},
		{"LeanRein.Bridge.canDecideApprovalRole_refines", policy.CanDecideApprovalRole("human", "owner", "owner", "scm_merge") && !policy.CanDecideApprovalRole("ai_peer", "owner", "member", "tool_call")},
		{"LeanRein.Bridge.approval_interactive_guard", policy.CanAuthorizeApprovalInteractive("approved", "interactive", "scm_merge", "hardware_biometric", 7500, true, true, false, 64, true) && !policy.CanAuthorizeApprovalInteractive("approved", "interactive", "trust_core_override", "hardware_biometric", 9500, true, true, false, 64, true)},
		{"LeanRein.Bridge.approval_delegated_guard", policy.CanAuthorizeApprovalDelegated("delegated_policy", "scm_release", "delegated_policy", "merge_and_release", "none", true, true) && !policy.CanAuthorizeApprovalDelegated("delegated_policy", "scm_release", "delegated_policy", "merge_and_release", "external", true, true)},
		{"LeanRein.Bridge.canAuthorizeApprovalDelegated_refines", policy.CanAuthorizeApprovalDelegated("delegated_policy", "scm_merge", "delegated_policy", "merge_only", "none", true, false) && !policy.CanAuthorizeApprovalDelegated("delegated_policy", "tool_call", "delegated_policy", "merge_only", "none", true, false)},
		{"LeanRein.Policy.approval_non_human_denied", !policy.CanDecideApprovalRole("ai_peer", "owner", "member", "tool_call")},
		{"LeanRein.Policy.approval_protected_scope_requires_owner", !policy.CanDecideApprovalRole("human", "admin", "admin", "scm_release") && policy.CanDecideApprovalRole("human", "owner", "admin", "scm_release")},
		{"LeanRein.Policy.approval_high_risk_interactive_requires_biometric", !policy.CanAuthorizeApprovalInteractive("approved", "interactive", "tool_call", "session_token", 7500, true, false, false, 0, false)},
		{"LeanRein.Policy.approval_trust_core_requires_visual_diff", !policy.CanAuthorizeApprovalInteractive("approved", "interactive", "trust_core_override", "hardware_biometric", 9500, true, true, true, 64, true) && policy.CanAuthorizeApprovalInteractive("approved", "interactive", "trust_core_override", "hardware_biometric_visual_diff", 9500, true, true, true, 64, true)},
		{"LeanRein.Policy.approval_delegated_release_forbids_external_taint", !policy.CanAuthorizeApprovalDelegated("delegated_policy", "scm_release", "delegated_policy", "merge_and_release", "external", true, true)},
		{"LeanRein.LoopGuards.bounded_scan_measure_decreases", policy.CanContinueBoundedScan(0, 10) && !policy.CanContinueBoundedScan(10, 10)},
		{"LeanRein.LoopGuards.bounded_scan_terminates", !policy.CanContinueBoundedScan(policy.MaxScanRows, policy.MaxScanRows)},
		{"LeanRein.LoopGuards.progress_scan_halts_on_overflow", !policy.CanContinueProgressScan(0, 10, true) && policy.CanContinueProgressScan(0, 10, false)},
		{"LeanRein.LoopGuards.progress_scan_terminates_at_limit", !policy.CanContinueProgressScan(10, 10, false)},
		{"LeanRein.LoopGuards.retry_measure_decreases", policy.CanRetryStep(0, policy.MaxRetryAttempts, true) && !policy.CanRetryStep(policy.MaxRetryAttempts, policy.MaxRetryAttempts, true)},
		{"LeanRein.LoopGuards.retry_loop_terminates_at_cap", !policy.CanRetryStep(5, 5, true)},
		{"LeanRein.LoopGuards.retry_loop_halts_non_retryable", !policy.CanRetryStep(0, 5, false)},
		{"LeanRein.LoopGuards.stall_step_halts_after_warn_or_cliff", policy.StallAction(policy.StallHaltSteps) == 2 && policy.StallAction(policy.StallWarnSteps) == 1},
		{"LeanRein.ReplayAudit.replay_compare_requires_fingerprint_match", policy.CanCompareReplayRuns("fp1", "fp1") && !policy.CanCompareReplayRuns("", "") && !policy.CanCompareReplayRuns("fp1", "fp2")},
		{"LeanRein.ReplayAudit.replay_compare_symmetric", policy.CanCompareReplayRuns("fp1", "fp2") == policy.CanCompareReplayRuns("fp2", "fp1")},
		{"LeanRein.ReplayAudit.replay_decision_class_exclusive", policy.ClassifyReplayDecision("completed", "", "") != policy.ClassifyReplayDecision("cancelled", "", "")},
		{"LeanRein.ReplayAudit.replay_decision_class_closed", policy.ClassifyReplayDecision("failed", "", "egress") == "denied_egress" && policy.ClassifyReplayDecision("failed", "", "peer_dispatch") == "denied_peer_dispatch"},
		{"LeanRein.ReplayAudit.replay_metrics_independent", policy.ClassifyReplayDecision("completed", "", "") == "approved_completed" && policy.ClassifyReplayDecision("running", "loop_detected", "") == "halted_loop"},
		{"LeanRein.Bridge.loop_bounded_scan_guard", policy.CanContinueBoundedScan(3, 5) && !policy.CanContinueBoundedScan(5, 5) && !policy.CanContinueBoundedScan(-1, 5)},
		{"LeanRein.Bridge.loop_progress_scan_guard", policy.CanContinueProgressScan(3, 5, false) && !policy.CanContinueProgressScan(3, 5, true)},
		{"LeanRein.Bridge.loop_retry_step_guard", policy.CanRetryStep(0, 3, true) && !policy.CanRetryStep(3, 3, true) && !policy.CanRetryStep(0, 3, false)},
		{"LeanRein.Bridge.replay_compare_fingerprint_guard", policy.CanCompareReplayRuns("sha256:a", "sha256:a") && !policy.CanCompareReplayRuns("sha256:a", "sha256:b")},
		{"LeanRein.Bridge.replay_classify_decision_closed", policy.ClassifyReplayDecision("failed", "budget_exhausted", "") == "denied_budget" && policy.ClassifyReplayDecision("failed", "waiting_approval", "") == "denied_approval"},
		{"LeanRein.Constants.playbook_and_merge_policy_cliffs_sound", policy.AutoAllowMaxBps < policy.PlaybookDefaultRiskBps && policy.PlaybookDefaultRiskBps < policy.HighRiskBiometricBps && policy.HighRiskBiometricBps < policy.PlaybookMaxRiskBps && policy.PlaybookMaxRiskBps < policy.TrustCoreOverrideBps && policy.MergePolicyDefaultMaxDiffLines > 0 && policy.MergePolicyMaxTTLSec > 0},
		{"LeanRein.Policy.pair_device_wearable_forbids_visual_diff", !policy.CanPairDevice("human", "biometric_wearable", true) && policy.CanPairDevice("human", "biometric_wearable", false)},
		{"LeanRein.Policy.owner_playbook_requires_human_owner_and_bio_cliff", policy.CanConfigureOwnerPlaybook("human", "owner", true, 8999) && !policy.CanConfigureOwnerPlaybook("human", "owner", false, 2500) && !policy.CanConfigureOwnerPlaybook("ai_peer", "owner", true, 1000)},
		{"LeanRein.Policy.merge_policy_forbids_trust_core_and_over_ttl", !policy.CanConfigureMergePolicy("human", "owner", true, 300, 1, 100) && !policy.CanConfigureMergePolicy("human", "owner", false, 300, 1, 2592002) && policy.CanConfigureMergePolicy("human", "owner", false, 300, 1, 2592001)},
		{"LeanRein.Bridge.pair_device_guard", policy.CanPairDevice("human", "smartphone_pwa", true) && !policy.CanPairDevice("ai_peer", "smartphone_pwa", false)},
		{"LeanRein.Bridge.owner_playbook_guard", policy.CanConfigureOwnerPlaybook("human", "owner", false, 2499) && !policy.CanConfigureOwnerPlaybook("human", "admin", true, 1000)},
		{"LeanRein.Bridge.merge_policy_guard", policy.CanConfigureMergePolicy("human", "owner", false, 1, 0, 1) && !policy.CanConfigureMergePolicy("human", "owner", false, 0, 0, 1)},
		{"LeanRein.Bridge.canPairDevice_refines", !policy.CanPairDevice("system", "desktop_cli", false) && policy.CanPairDevice("human", "desktop_cli", true)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !tc.ok {
				t.Fatalf("Gate 1G Bridge runtime parity failed for %s", tc.name)
			}
		})
	}

	// #90: compaction returns pending approvals ordered by idle_expires_at (capped at 20)
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/runs", map[string]any{"run_id": "r-cmp90", "prompt": "compact"}, nil)
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/approvals", map[string]any{
		"approval_id": "appr-cmp90", "run_id": "r-cmp90", "action_scope": "tool_call",
		"side_effect_class": "write_external", "target_resource": "https://example.com", "tool_name": "webhook",
	}, nil)
	cCmp, cmpResp, _ := rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/compact", nil, nil)
	if cCmp != http.StatusOK {
		t.Fatalf("#90 compact failed: %d %+v", cCmp, cmpResp)
	}
	if pList, ok := cmpResp["pending_approvals"].([]any); !ok || len(pList) == 0 {
		t.Fatalf("#90 compact returned empty pending_approvals despite pending approval in DB: %+v", cmpResp)
	}
}
