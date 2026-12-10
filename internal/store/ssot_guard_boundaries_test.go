package store

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tjm8874/LeanRein/internal/principal"
)

// TestSSOTGuardBehavioralBoundaries verifies production Store boundaries for
// Gate 3 Go behavioral guard mutations G04–G07 (#134, #135):
//   - G04: approvals.status terminal rejection via policy.CanTransitionApprovalStatus
//   - G05: external_effects.status terminal rejection via policy.CanFinalizeEffect
//   - G06: trust_core_override hardware attestation via policy.VerifyHardwareBiometricAssurance
//   - G07: usage_ledger.state terminal rejection via policy.CanTransitionUsageState
func TestSSOTGuardBehavioralBoundaries(t *testing.T) {
	ctx := context.Background()
	st, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	if err := st.BootstrapProject(ctx, BootstrapParams{
		ProjectID:            "proj-g",
		ProjectName:          "ProjG",
		RootPath:             t.TempDir(),
		OwnerID:              "human:owner",
		InferenceEgress:      "cloud_allowed",
		ChannelEgress:        "standard",
		ProjectDailyMicroUSD: 100000,
	}); err != nil {
		t.Fatalf("BootstrapProject: %v", err)
	}

	// --- G04: approvals.status terminal guard via DecideApprovalRejected ---
	t.Run("G04_ApprovalFSMTerminalGuard", func(t *testing.T) {
		if err := st.CreatePendingApproval(ctx, PendingApprovalReq{
			ApprovalID: "ap-g04", ProjectID: "proj-g", RequestedBy: "human:owner",
			ActionScope: principal.ScopeToolCall, ToolName: "run",
			SideEffectClass: principal.EffectWriteLocal, TargetResource: "file.txt",
			CanonicalArgsHash: "h-g04", CommandPreview: "edit", RiskScoreBps: 3000,
		}); err != nil {
			t.Fatalf("CreatePendingApproval: %v", err)
		}
		if err := st.ApproveWithSessionToken(ctx, "ap-g04", "human:owner"); err != nil {
			t.Fatalf("ApproveWithSessionToken: %v", err)
		}
		err := st.DecideApprovalRejected(ctx, "ap-g04", "human:owner")
		if err == nil || !errors.Is(err, ErrApprovalNotPending) || !strings.Contains(err.Error(), "current=approved") {
			t.Fatalf("G04_APPROVAL_FSM_TERMINAL_GUARD_BROKEN: expected Go CanTransitionApprovalStatus guard error with current=approved, got %v", err)
		}
	})

	// --- G05: external_effects.status terminal guard via CompleteEffect ---
	t.Run("G05_EffectFSMTerminalGuard", func(t *testing.T) {
		if _, err := st.PreparePeerDispatch(ctx, PeerDispatchSpec{
			EffectID: "ef-g05", ProjectID: "proj-g", SessionID: "sess-proj-g",
			ConnectorID: "local-qwen4", TargetPeerID: "agent:local-qwen4",
			IdempotencyKey: "ik-g05", PayloadJSON: `{"p":"1"}`,
		}); err != nil {
			t.Fatalf("PreparePeerDispatch: %v", err)
		}
		if err := st.CompleteEffect(ctx, "ef-g05", "rcpt-1", true); err != nil {
			t.Fatalf("CompleteEffect confirm: %v", err)
		}
		err := st.CompleteEffect(ctx, "ef-g05", "rcpt-2", false)
		if err == nil || !strings.Contains(err.Error(), "canceled_before_dispatch") {
			t.Fatalf("G05_EFFECT_FSM_TERMINAL_GUARD_BROKEN: expected Go CanFinalizeEffect guard error, got %v", err)
		}
	})

	// --- G06: trust_core_override hardware biometric assurance guard via ApproveWithDeviceProof ---
	t.Run("G06_ApprovalHardwareAssuranceGuard", func(t *testing.T) {
		cliPEM, cliPriv := generateEd25519PEM(t)
		if err := st.PairDevice(ctx, DeviceRegistration{
			DeviceID: "dev-cli-g06", PrincipalID: "human:owner", DeviceKind: "desktop_cli",
			DeviceLabel: "Desktop CLI Soft Key", PublicKeyPEM: cliPEM, BiometricCapable: true, VisualDiffCapable: true,
		}); err != nil {
			t.Fatalf("PairDevice desktop_cli: %v", err)
		}
		if err := st.CreatePendingApproval(ctx, PendingApprovalReq{
			ApprovalID: "ap-g06", ProjectID: "proj-g", RequestedBy: "human:owner",
			ActionScope: principal.ScopeTrustCoreOverride, ToolName: "edit",
			SideEffectClass: principal.EffectDestructive, TargetResource: "ci/trust_core.paths",
			CanonicalArgsHash: "h-g06", CommandPreview: "diff", RiskScoreBps: 9500,
		}); err != nil {
			t.Fatalf("CreatePendingApproval: %v", err)
		}
		cp, err := st.IssueChallenge(ctx, "ch-g06", "ap-g06", "dev-cli-g06", 120)
		if err != nil {
			t.Fatalf("IssueChallenge: %v", err)
		}
		ad, cd, sp := BuildWebAuthnAssertion("localhost", "http://localhost:8420", 1, true, true, cp.SigningMessage())
		sig := ed25519.Sign(cliPriv, sp)
		_, err = st.ApproveWithDeviceProof(ctx, "ap-g06", "human:owner", "dev-cli-g06", "ch-g06", nil, &WebAuthnAssertion{
			RPID: "localhost", ExpectedOrigin: "http://localhost:8420", HardwareAttested: true,
			AuthenticatorData: ad, ClientDataJSON: cd, Signature: sig, DisplayedDiffSHA: cp.SummarySHA256,
		})
		if err == nil || !errors.Is(err, ErrWebAuthnUVRequired) {
			t.Fatalf("G06_HARDWARE_ASSURANCE_GUARD_BROKEN: expected ErrWebAuthnUVRequired rejecting desktop_cli software key for trust_core_override, got %v", err)
		}
	})

	// --- G07: usage_ledger.state terminal FSM guard via SettleReservation ---
	t.Run("G07_UsageLedgerFSMTerminalGuard", func(t *testing.T) {
		caps := SixTierCaps{OwnerDailyMicroUSD: 100000, ProjectDailyMicroUSD: 100000, StepMaxMicroUSD: 10000}
		if err := st.Reserve6Tier(ctx, ReserveRequest{
			ReservationID: "res-g07", ProjectID: "proj-g", PrincipalID: "human:owner",
			EndpointID: "local", Model: "qwen", ReserveMicroUSD: 1000, Caps: caps,
		}); err != nil {
			t.Fatalf("Reserve6Tier: %v", err)
		}
		if err := st.SettleReservation(ctx, "res-g07", 500, 10, 20, 5, false); err != nil {
			t.Fatalf("SettleReservation initial settle: %v", err)
		}
		err := st.SettleReservation(ctx, "res-g07", 0, 0, 0, 0, true)
		if err == nil || !strings.Contains(err.Error(), "illegal FSM transition settled -> refunded") {
			t.Fatalf("G07_USAGE_LEDGER_FSM_GUARD_BROKEN: expected Go CanTransitionUsageState guard error for settled -> refunded, got %v", err)
		}
	})
}

// TestIssue135_PolicyWiringManifestGeneratedFromLeanSSOT verifies #135:
// ci/policy_wiring_rules.gen.json is generated from Lean SSOTIr (covering all 4 FSMs
// including approvals) and scripts/check_policy_wiring.py contains zero handwritten
// FORBIDDEN_CLIFF_PATTERNS or AST_METHOD_WIRING_RULES arrays.
func TestIssue135_PolicyWiringManifestGeneratedFromLeanSSOT(t *testing.T) {
	root := filepath.Join("..", "..")
	manifestBytes, err := os.ReadFile(filepath.Join(root, "ci", "policy_wiring_rules.gen.json"))
	if err != nil {
		t.Fatalf("#135 missing Lean-generated ci/policy_wiring_rules.gen.json: %v", err)
	}
	var doc struct {
		ForbiddenCliffPatterns []map[string]any `json:"forbidden_cliff_patterns"`
		AstMethodWiringRules   []struct {
			RequiredCall string `json:"required_call"`
		} `json:"ast_method_wiring_rules"`
	}
	if err := json.Unmarshal(manifestBytes, &doc); err != nil {
		t.Fatalf("#135 invalid JSON in ci/policy_wiring_rules.gen.json: %v", err)
	}
	if len(doc.ForbiddenCliffPatterns) < 6 {
		t.Fatalf("#135 expected >=6 Lean-generated cliff patterns, got %d", len(doc.ForbiddenCliffPatterns))
	}
	hasApprovalAST := false
	for _, r := range doc.AstMethodWiringRules {
		if r.RequiredCall == "policy.CanTransitionApprovalStatus" {
			hasApprovalAST = true
			break
		}
	}
	if !hasApprovalAST {
		t.Fatalf("#135 ci/policy_wiring_rules.gen.json missing required AST wiring for policy.CanTransitionApprovalStatus")
	}
	pySrc, err := os.ReadFile(filepath.Join(root, "scripts", "check_policy_wiring.py"))
	if err != nil {
		t.Fatalf("#135 read check_policy_wiring.py: %v", err)
	}
	txt := string(pySrc)
	if strings.Contains(txt, "FORBIDDEN_CLIFF_PATTERNS = [") || strings.Contains(txt, "AST_METHOD_WIRING_RULES = [") {
		t.Fatalf("#135 scripts/check_policy_wiring.py still contains handwritten FORBIDDEN_CLIFF_PATTERNS or AST_METHOD_WIRING_RULES")
	}
}
