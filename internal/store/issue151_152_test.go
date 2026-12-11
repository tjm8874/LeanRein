package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/tjm8874/LeanRein/internal/principal"
)

// TestIssue151_PairedDevicesFSMAndApprovalGuards verifies #151:
// 1. Lean-generated SQLite trigger `paired_devices_status_fsm_guard` blocks `revoked -> active` un-revocation.
// 2. `RevokeDevice` rejects re-revoking an already revoked device via Lean SSOT FSM guard.
// 3. `ApproveWithSessionToken` rejects high-risk (>=7500 bps) and critical scopes (`scm_merge`)
//    at the Go policy boundary with `ErrWebAuthnUVRequired` (killing mutant G08).
func TestIssue151_PairedDevicesFSMAndApprovalGuards(t *testing.T) {
	ctx := context.Background()
	st, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	if err := st.BootstrapProject(ctx, BootstrapParams{
		ProjectID: "p151", ProjectName: "P151", RootPath: t.TempDir(),
		OwnerID: "human:owner", InferenceEgress: "cloud_allowed", ChannelEgress: "standard",
	}); err != nil {
		t.Fatalf("BootstrapProject: %v", err)
	}

	// 1. Seed active device, revoke it via RevokeDevice, then verify:
	//    (a) second RevokeDevice fails (revoked -> revoked blocked by Go FSM guard),
	//    (b) raw SQL `revoked -> active` fails (blocked by `paired_devices_status_fsm_guard`).
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO paired_devices VALUES ('dev-151','human:owner','desktop_cli','CLI 151','pem151',0,1,0,'active',1000,NULL)`,
	); err != nil {
		t.Fatalf("seed paired_devices: %v", err)
	}
	if err := st.RevokeDevice(ctx, "dev-151"); err != nil {
		t.Fatalf("RevokeDevice active->revoked failed: %v", err)
	}
	if err := st.RevokeDevice(ctx, "dev-151"); err == nil {
		t.Fatalf("#151 expected second RevokeDevice on revoked device to fail")
	}
	if _, err := st.DB().ExecContext(ctx,
		"UPDATE paired_devices SET status = 'active', revoked_at = NULL WHERE device_id = 'dev-151'",
	); err == nil {
		t.Fatalf("#151 expected paired_devices_status_fsm_guard to block revoked -> active")
	}

	// 2. High-risk approval (>= 7500 bps) MUST be rejected at Go policy boundary with ErrWebAuthnUVRequired.
	if err := st.CreatePendingApproval(ctx, PendingApprovalReq{
		ApprovalID: "ap-151-hi", ProjectID: "p151", RequestedBy: "human:owner",
		RequiredRole: "owner", ActionScope: principal.ScopeToolCall, ToolName: "shell",
		SideEffectClass: principal.EffectDestructive, TaintSource: "none",
		TargetResource: "/tmp/x", CanonicalArgsHash: "h151", CommandPreview: "rm -rf /tmp/x",
		RiskScoreBps: 7500,
	}); err != nil {
		t.Fatalf("CreatePendingApproval hi: %v", err)
	}
	if err := st.ApproveWithSessionToken(ctx, "ap-151-hi", "human:owner"); !errors.Is(err, ErrWebAuthnUVRequired) {
		t.Fatalf("G08_SESSION_TOKEN_GUARD_BROKEN: expected ErrWebAuthnUVRequired for risk=7500, got %v", err)
	}

	// 3. Critical scope (`scm_merge`) MUST be rejected at Go policy boundary with ErrWebAuthnUVRequired.
	if err := st.CreatePendingApproval(ctx, PendingApprovalReq{
		ApprovalID: "ap-151-mrg", ProjectID: "p151", RequestedBy: "human:owner",
		RequiredRole: "owner", ActionScope: principal.ScopeSCMMerge, ToolName: "merge",
		SideEffectClass: principal.EffectWriteExternal, TaintSource: "none",
		TargetResource: "pr:151", CanonicalArgsHash: "main@sha151", CommandPreview: "merge pr 151",
		RiskScoreBps: 7500,
	}); err != nil {
		t.Fatalf("CreatePendingApproval scm_merge: %v", err)
	}
	if err := st.ApproveWithSessionToken(ctx, "ap-151-mrg", "human:owner"); !errors.Is(err, ErrWebAuthnUVRequired) {
		t.Fatalf("G08_SESSION_TOKEN_GUARD_BROKEN: expected ErrWebAuthnUVRequired for scm_merge, got %v", err)
	}
}

// TestIssue152_PreEditMethodContractReverseLookup verifies #152:
// 1. Real repo query for (internal/api/v120_routes.go, handleCancelRun) returns both
//    CanTransitionRunStatus & CanTransitionUsageState + Bridge theorems + #134 without stepRunPersistent.
// 2. Real repo query for (internal/run/collab.go, ConsultPeer) returns 1 required + 2 forbidden rules.
// 3. Temp fixture verifies unresolved theorem mapping, multi-file same-method ambiguity + disambiguation,
//    missing inputs reporting, and strict read-only preservation of generated artifacts/locks/receipts.
func TestIssue152_PreEditMethodContractReverseLookup(t *testing.T) {
	root := filepath.Join("..", "..")
	script := filepath.Join(root, "scripts", "query_method_contract.py")
	if _, err := os.Stat(script); err != nil {
		t.Fatalf("#152 scripts/query_method_contract.py missing: %v", err)
	}

	hashFile := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		sum := sha256.Sum256(b)
		return hex.EncodeToString(sum[:])
	}
	watchFiles := []string{
		filepath.Join(root, "ci", "policy_wiring_rules.gen.json"),
		filepath.Join(root, "ci", "theorem_locks.json"),
		filepath.Join(root, "ci", "verification_receipt.json"),
	}
	beforeHashes := make([]string, len(watchFiles))
	for i, wf := range watchFiles {
		beforeHashes[i] = hashFile(wf)
	}

	// 1. handleCancelRun
	outCancel, err := exec.Command("python3", script, "--repo-root", root, "--file", "internal/api/v120_routes.go", "--method", "handleCancelRun", "--json").CombinedOutput()
	if err != nil {
		t.Fatalf("#152 handleCancelRun lookup failed: %v\n%s", err, string(outCancel))
	}
	var cancelRep struct {
		HandlerStatus string `json:"handler_verification_status"`
		Rules         []struct {
			Kind    string `json:"kind"`
			Target  string `json:"target"`
			Method  string `json:"method"`
			Theorem struct {
				BridgeTheorem string `json:"bridge_theorem"`
				Status        string `json:"status"`
			} `json:"theorem"`
		} `json:"rules"`
		RelatedContracts []struct {
			Issue         int    `json:"issue"`
			ReferenceOnly bool   `json:"reference_only"`
			ReproTest     string `json:"repro_test"`
		} `json:"related_issue_contracts"`
	}
	if err := json.Unmarshal(outCancel, &cancelRep); err != nil {
		t.Fatalf("unmarshal handleCancelRun: %v", err)
	}
	if cancelRep.HandlerStatus != "not_executed_static_lookup_only" {
		t.Fatalf("#152 unexpected handler_verification_status: %q", cancelRep.HandlerStatus)
	}
	seenTargets := map[string]string{}
	for _, r := range cancelRep.Rules {
		if r.Method != "handleCancelRun" {
			t.Fatalf("#152 leaked rule from method %q into handleCancelRun", r.Method)
		}
		seenTargets[r.Target] = r.Theorem.BridgeTheorem
	}
	if seenTargets["policy.CanTransitionRunStatus"] != "LeanRein.Bridge.fsm_run_terminal_absorbing" ||
		seenTargets["policy.CanTransitionUsageState"] != "LeanRein.Bridge.fsm_usage_ledger_reserved_only" {
		t.Fatalf("#152 handleCancelRun missing expected Bridge theorems: %+v", seenTargets)
	}
	if _, leaked := seenTargets["policy.CanStepRunStatus"]; leaked {
		t.Fatalf("#152 stepRunPersistent rule leaked into handleCancelRun")
	}
	found134 := false
	for _, c := range cancelRep.RelatedContracts {
		if c.Issue == 134 && c.ReferenceOnly && c.ReproTest == "TestSSOTGuardBehavioralBoundaries/G07_UsageLedgerFSMTerminalGuard" {
			found134 = true
		}
	}
	if !found134 {
		t.Fatalf("#152 handleCancelRun missing #134 reference-only contract: %+v", cancelRep.RelatedContracts)
	}

	// 2. ConsultPeer
	outPeer, err := exec.Command("python3", script, "--repo-root", root, "--file", "internal/run/collab.go", "--method", "ConsultPeer", "--json").CombinedOutput()
	if err != nil {
		t.Fatalf("#152 ConsultPeer lookup failed: %v\n%s", err, string(outPeer))
	}
	var peerRep struct {
		Rules []struct {
			Kind   string `json:"kind"`
			Target string `json:"target"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(outPeer, &peerRep); err != nil {
		t.Fatalf("unmarshal ConsultPeer: %v", err)
	}
	peerMap := map[string]string{}
	for _, r := range peerRep.Rules {
		peerMap[r.Target] = r.Kind
	}
	if peerMap["*.PrepareReserveAndDispatchPeerAtomic"] != "required" ||
		peerMap["*.Reserve6Tier"] != "forbidden" ||
		peerMap["*.MarkEffectDispatched"] != "forbidden" {
		t.Fatalf("#152 ConsultPeer rules mismatch: %+v", peerMap)
	}

	// 3. Temp fixture: missing theorem mapping, same-method ambiguity, and missing theorem_locks.json.
	fxDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(fxDir, "ci"), 0o755); err != nil {
		t.Fatal(err)
	}
	fxWiring := `{
  "forbidden_cliff_patterns": [{"regex": "999", "description": "dummy"}],
  "ast_method_wiring_rules": [
    {"file": "internal/a/foo.go", "method": "DoWork", "required_call": "policy.UnmappedFunc", "reason": "missing manifest entry"},
    {"file": "internal/b/bar.go", "method": "DoWork", "forbidden_call": "*.UnsafeOp", "reason": "same method in second file"}
  ]
}`
	if err := os.WriteFile(filepath.Join(fxDir, "ci", "policy_wiring_rules.gen.json"), []byte(fxWiring), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fxDir, "ci", "policy_manifest.json"), []byte(`{"functions":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	outFx, err := exec.Command("python3", script, "--repo-root", fxDir, "--method", "DoWork", "--json").CombinedOutput()
	if err != nil {
		t.Fatalf("#152 fixture lookup failed: %v\n%s", err, string(outFx))
	}
	var fxRep struct {
		Ambiguous     []map[string]string `json:"ambiguous_candidates"`
		Unresolved    []map[string]string `json:"unresolved"`
		MissingInputs []string            `json:"missing_inputs"`
	}
	if err := json.Unmarshal(outFx, &fxRep); err != nil {
		t.Fatalf("unmarshal fixture: %v", err)
	}
	if len(fxRep.Ambiguous) != 2 {
		t.Fatalf("#152 expected 2 ambiguous candidates for DoWork without --file, got %+v", fxRep.Ambiguous)
	}
	if len(fxRep.Unresolved) == 0 {
		t.Fatalf("#152 expected unresolved entry for policy.UnmappedFunc, got empty")
	}
	if len(fxRep.MissingInputs) == 0 {
		t.Fatalf("#152 expected missing_inputs for absent theorem_locks.json / issue_contracts, got empty")
	}

	// Verify read-only: no generated files, locks, or receipts were touched.
	for i, wf := range watchFiles {
		if after := hashFile(wf); after != beforeHashes[i] {
			t.Fatalf("#152 query_method_contract.py mutated %s!", wf)
		}
	}
}
