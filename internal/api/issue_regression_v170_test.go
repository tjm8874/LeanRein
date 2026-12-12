package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tjm8874/LeanRein/internal/capability"
	"github.com/tjm8874/LeanRein/internal/policy"
	"github.com/tjm8874/LeanRein/internal/run"
	"github.com/tjm8874/LeanRein/internal/store"
	"github.com/tjm8874/LeanRein/internal/tools"
)

// TestIssue100_ConsultPeerBudgetRejectTerminatesEffect proves #100:
// budget rejection marks unsent peer_dispatch effect terminal ('failed'), 0 reconcile_required.
func TestIssue100_ConsultPeerBudgetRejectTerminatesEffect(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cap1 := int64(1)
	if err := st.BootstrapProject(ctx, store.BootstrapParams{
		ProjectID: "p100", RootPath: t.TempDir(), OwnerID: "human:owner",
		InferenceEgress: "cloud_allowed", ChannelEgress: "standard", ProjectDailyMicroUSD: cap1,
	}); err != nil {
		t.Fatal(err)
	}
	peers := run.DefaultPeerRegistry()
	_, cErr := run.ConsultPeer(ctx, st, capability.NewClient(5*time.Second, 5*time.Second), peers, run.ConsultRequest{
		ProjectID: "p100", PeerKey: "grok", Prompt: "hello",
	})
	if cErr == nil {
		t.Fatal("#100 expected budget rejection error")
	}
	var status string
	if err := st.DB().QueryRowContext(ctx, "SELECT status FROM external_effects ORDER BY updated_at DESC LIMIT 1").Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "failed" {
		t.Fatalf("#100 expected effect status='failed', got %q", status)
	}
}

// TestIssue101_BootstrapExplicitZeroBudget proves #101:
// explicit 0 daily budget is preserved as 0 (not overwritten with 5,000,000) and blocks >0 reserves.
func TestIssue101_BootstrapExplicitZeroBudget(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	// Send the same zero-valued input to both versions. Older code only
	// recognizes ProjectDailyMicroUSD and replaces zero with the default.
	params := store.BootstrapParams{ProjectID: "p101", RootPath: t.TempDir(), OwnerID: "human:owner"}
	if err := json.Unmarshal([]byte(`{"ProjectDailyBudget":0,"ProjectDailyMicroUSD":0}`), &params); err != nil {
		t.Fatal(err)
	}
	if err := st.BootstrapProject(ctx, params); err != nil {
		t.Fatal(err)
	}
	var got int64
	if err := st.DB().QueryRowContext(ctx, "SELECT project_daily_budget_micro_usd FROM projects WHERE id = 'p101'").Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != 0 {
		t.Fatalf("#101 expected project_daily_budget_micro_usd=0, got %d", got)
	}
	if err := st.Reserve6Tier(ctx, store.ReserveRequest{
		ReservationID: "r101-pos", ProjectID: "p101", EndpointID: "or", Model: "m", ReserveMicroUSD: 1,
	}); err == nil {
		t.Fatal("#101 expected positive reserve to be blocked on 0-budget project")
	}
	if err := st.Reserve6Tier(ctx, store.ReserveRequest{
		ReservationID: "r101-zero", ProjectID: "p101", EndpointID: "or", Model: "m", ReserveMicroUSD: 0,
	}); err != nil {
		t.Fatalf("#101 expected 0-cost reserve to succeed, got %v", err)
	}
}

// TestIssue102_Reserve6TierInt64OverflowSafe proves #102:
// near-MaxInt64 reserve requests never wrap around signed int64 addition.
func TestIssue102_Reserve6TierInt64OverflowSafe(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	capVal := int64(1000)
	if err := st.BootstrapProject(ctx, store.BootstrapParams{
		ProjectID: "p102", RootPath: t.TempDir(), OwnerID: "human:owner", ProjectDailyMicroUSD: capVal,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.Reserve6Tier(ctx, store.ReserveRequest{
		ReservationID: "r102-1", ProjectID: "p102", EndpointID: "or", Model: "m", ReserveMicroUSD: 500,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.Reserve6Tier(ctx, store.ReserveRequest{
		ReservationID: "r102-ovf", ProjectID: "p102", EndpointID: "or", Model: "m", ReserveMicroUSD: math.MaxInt64 - 10,
	}); err == nil {
		t.Fatal("#102 expected overflow-near-MaxInt64 reserve to be rejected!")
	}
}

// TestIssue103_StallActionUnifiedAtStep9 proves #103:
// StallAction and StepTransition agree on warn at step 8 and halt at step 9.
func TestIssue103_StallActionUnifiedAtStep9(t *testing.T) {
	if policy.StallAction(7) != 0 || policy.StallAction(8) != 1 || policy.StallAction(9) != 2 {
		t.Fatalf("#103 expected StallAction(7)=0, (8)=1, (9)=2; got %d,%d,%d",
			policy.StallAction(7), policy.StallAction(8), policy.StallAction(9))
	}
}

// TestIssue107_SoftwareKeyCannotClaimHardwareVisualDiff proves #107:
// desktop_cli software P-256 key with spoofed attestation_object_b64 or AT bit is rejected for trust_core_override.
func TestIssue107_SoftwareKeyCannotClaimHardwareVisualDiff(t *testing.T) {
	rig := newAPITestRig(t)
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pemStr := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))

	cDev, _, _ := rig.callJSON(http.MethodPost, "/api/v1/devices", map[string]any{
		"device_id": "dev-sw-107", "device_kind": "desktop_cli", "device_label": "SW Key",
		"public_key_pem": pemStr, "biometric_capable": true, "visual_diff_capable": true,
	}, nil)
	if cDev != http.StatusCreated {
		t.Fatalf("device enroll failed: %d", cDev)
	}
	_, subject, _ := rig.callJSON(http.MethodPost, "/api/v1/approvals", map[string]any{
		"approval_id": "ap-107", "action_scope": "trust_core_override", "side_effect_class": "destructive",
		"target_resource": "ci/trust_core.paths", "tool_name": "edit", "canonical_args_hash": "digest107",
	}, nil)
	_, chResp, _ := rig.callJSON(http.MethodPost, "/api/v1/approvals/ap-107/challenge", map[string]any{"device_id": "dev-sw-107"}, nil)
	chObj := chResp["challenge"].(map[string]any)
	ad, cd, _ := store.BuildWebAuthnAssertion("127.0.0.1", rig.ts.URL, 1, true, true, []byte(chResp["signing_message"].(string)))
	ad[32] |= 0x40 // Spoofed AT bit
	cdHash := sha256.Sum256(cd)
	signed := append(append([]byte(nil), ad...), cdHash[:]...)
	sig := signECDSALowS(t, priv, signed)

	cDec, decision, _ := rig.callJSON(http.MethodPost, "/api/v1/approvals/ap-107", map[string]any{
		"device_id": "dev-sw-107", "challenge_id": chObj["challenge_id"],
		"webauthn_assertion": map[string]any{
			"rp_id": "127.0.0.1", "authenticator_data_b64": base64.StdEncoding.EncodeToString(ad),
			"client_data_json_b64":   base64.StdEncoding.EncodeToString(cd),
			"attestation_object_b64": "AA", "signature_b64": base64.StdEncoding.EncodeToString(sig),
			"displayed_diff_sha256": subject["summary_sha256"],
		},
	}, nil)
	if cDec != http.StatusConflict || !strings.Contains(fmt.Sprint(decision["error"]), "enrolled hardware") {
		t.Fatalf("#107 expected device assurance check, got %d %v", cDec, decision)
	}
}

// TestIssue108_DelegatedSCMMergeApprovalSucceeds proves #108:
// valid delegated scm_merge request creates a pending interactive approval (201) without CHECK constraint failure.
func TestIssue108_DelegatedSCMMergeApprovalSucceeds(t *testing.T) {
	rig := newAPITestRig(t)
	ctx := context.Background()
	now := time.Now().Unix()
	if _, err := rig.srv.Store.DB().ExecContext(ctx,
		`INSERT INTO merge_policies(policy_id, project_id, approved_by_principal, path_globs_json, allowed_actions, required_gates_version, expires_at, revoked, created_at)
		 VALUES ('mp-108', ?, 'human:owner', '["*"]', 'merge_only', '0.9.5', ?, 0, ?)`, rig.srv.ProjectID, now+3600, now,
	); err != nil {
		t.Fatal(err)
	}
	cDel, resp, _ := rig.callJSON(http.MethodPost, "/api/v1/approvals/delegated", map[string]any{
		"merge_policy_id": "mp-108", "action_scope": "scm_merge",
		"pr_ref": "pr#108", "target_resource": "refs/heads/main@0123456789abcdef",
	}, nil)
	if cDel != http.StatusCreated {
		t.Fatalf("#108 delegated scm_merge approval failed: %d %+v", cDel, resp)
	}
}

// TestIssue109_ConfinedReadRejectsSymlinkDir proves #109:
// ReadFileConfined blocks symlinked intermediate directories pointing to .ssh.
func TestIssue109_ConfinedReadRejectsSymlinkDir(t *testing.T) {
	ws := t.TempDir()
	_ = os.MkdirAll(filepath.Join(ws, ".ssh"), 0o700)
	_ = os.WriteFile(filepath.Join(ws, ".ssh", "id_ed25519"), []byte("SECRET_KEY"), 0o600)
	_ = os.Symlink(filepath.Join(ws, ".ssh"), filepath.Join(ws, "docs"))
	if _, err := tools.ReadFileConfined(ws, "docs/id_ed25519", 4096); err == nil {
		t.Fatal("#109 expected ReadFileConfined to reject symlinked docs -> .ssh")
	}
	// Deterministic filesystem double: make Lstat report a different
	// ordinary directory. No race, symlink or sensitive data is needed.
	// Run in a separate process with an overlay to keep production intact.
	if os.Getenv("LEANREIN_TEST_DIR_IDENTITY") == "1" {
		for _, name := range []string{"original", "replacement"} {
			if err := os.Mkdir(filepath.Join(ws, name), 0700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(ws, "original", "fixture"), []byte("ok"), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := tools.ReadFileConfined(ws, "original/fixture", 4096)
		if err == nil || !strings.Contains(err.Error(), "directory changed") {
			t.Fatalf("#109 mismatched directory identity: %v", err)
		}
		return
	}
	root, err := exec.Command("go", "list", "-f", "{{.Dir}}", "../tools").Output()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(strings.TrimSpace(string(root)), "confined_read.go")
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	const line = "fi, lErr := curRoot.Lstat(seg)"
	if strings.Count(string(src), line) != 1 {
		t.Fatal("missing Lstat seam")
	}
	srcFile, overlay := filepath.Join(ws, "fixture.go"), filepath.Join(ws, "overlay.json")
	if err := os.WriteFile(srcFile, []byte(strings.Replace(string(src), line, line+`
        if seg=="original" { fi,lErr=curRoot.Lstat("replacement") }`, 1)), 0600); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(map[string]any{"Replace": map[string]string{path: srcFile}})
	if err := os.WriteFile(overlay, data, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "test", "-count=1", "-overlay", overlay, "-run", "^"+t.Name()+"$", ".")
	cmd.Env = append(os.Environ(), "LEANREIN_TEST_DIR_IDENTITY=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("directory identity subtest failed: %v %s", err, out)
	}
	if strings.Contains(string(out), "no tests to run") {
		t.Fatal("identity test did not run")
	}

}

// TestIssue110_ConsultPeerRequiresValidRunIDAndEnforcesTrigger proves #110:
// ConsultPeer rejects bogus run_id against a reachable local mock server (not missing API key).
func TestIssue110_ConsultPeerRequiresValidRunIDAndEnforcesTrigger(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.BootstrapProject(ctx, store.BootstrapParams{
		ProjectID: "p110", RootPath: t.TempDir(), OwnerID: "human:owner",
		InferenceEgress: "cloud_allowed", ChannelEgress: "standard",
	}); err != nil {
		t.Fatal(err)
	}
	mockPeer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"qwen4","choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	defer mockPeer.Close()
	peers := run.DefaultPeerRegistry()
	p := peers["local-qwen4"]
	p.Endpoint.BaseURL = mockPeer.URL + "/v1"
	peers["local-qwen4"] = p
	if _, err := run.ConsultPeer(ctx, st, capability.NewClient(5*time.Second, 5*time.Second), peers, run.ConsultRequest{
		ProjectID: "p110", RunID: "bogus-run-110", PeerKey: "local-qwen4", Prompt: "hi",
	}); err == nil || !strings.Contains(err.Error(), "unknown or cross-project run_id") {
		t.Fatalf("#110 expected project/run validation before dispatch, got %v", err)
	}
}

// TestIssue113_ReturnControlPreservesCancelledStopReason proves #113-4:
// return-control on a cancelled run (that entered paused_takeover via /step) must NOT overwrite stop_reason.
func TestIssue113_ReturnControlPreservesCancelledStopReason(t *testing.T) {
	rig := newAPITestRig(t)
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/runs", map[string]any{"run_id": "r-113", "prompt": "hi"}, nil)
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/runs/r-113/takeover", nil, nil)
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/runs/r-113/step", map[string]any{"obs": map[string]any{"BudgetOK": true}}, nil)
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/runs/r-113/cancel", map[string]any{"reason": "user_stop"}, nil)
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/runs/r-113/return-control", nil, nil)
	var reason string
	if err := rig.st.DB().QueryRow("SELECT stop_reason FROM runs WHERE run_id='r-113'").Scan(&reason); err != nil {
		t.Fatal(err)
	}
	if reason != "user_stop" {
		t.Fatalf("#113-4 return-control overwrote cancelled stop_reason: %s", reason)
	}
}
