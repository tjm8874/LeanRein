package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/tjm8874/LeanRein/internal/capability"
	"github.com/tjm8874/LeanRein/internal/run"
	"github.com/tjm8874/LeanRein/internal/store"
)

// TestIssue115_GeminiPostConnectTimeoutNotPreSend proves #115:
// a post-connect response timeout on Google GenAI MUST NOT be classified as ErrPreSend (never refunded).
func TestIssue115_GeminiPostConnectTimeoutNotPreSend(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(400 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer slow.Close()

	cl := capability.NewClient(50*time.Millisecond, 50*time.Millisecond)
	ep := capability.Endpoint{
		ID:           "gemini-slow",
		Dialect:      capability.DialectGoogleGenAI,
		BaseURL:      slow.URL,
		DefaultModel: "gemini-2.5-pro",
		TrustZone:    "external_cloud",
	}
	_, err := cl.Chat(context.Background(), ep, capability.ChatRequest{
		Model:    "gemini-2.5-pro",
		Messages: []capability.Message{{Role: "user", Content: "hi"}},
	})
	if err == nil {
		t.Fatal("#115 expected timeout error")
	}
	if errors.Is(err, capability.ErrPreSend) {
		t.Fatalf("#115 SECURITY BREACH: post-connect Gemini timeout misclassified as ErrPreSend: %v", err)
	}
}

// TestIssue116_DBFSMTriggersBlockIllegalTransitions proves #116:
// Lean-generated SQLite FSM triggers block illegal transitions at the DB layer.
func TestIssue116_DBFSMTriggersBlockIllegalTransitions(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.BootstrapProject(ctx, store.BootstrapParams{
		ProjectID: "p116", RootPath: t.TempDir(), OwnerID: "human:owner",
	}); err != nil {
		t.Fatal(err)
	}
	// Seed completed & reconcile_required runs
	_, err = st.DB().ExecContext(ctx,
		`INSERT INTO runs(run_id, session_id, requester_principal_id, billing_project_id, idempotency_key, request_sha256, profile_id, profile_version, status, started_at)
		 VALUES ('r-done', 'sess-p116', 'human:owner', 'p116', 'ik1', 's1', 'default', 1, 'queued', 1),
		        ('r-rec',  'sess-p116', 'human:owner', 'p116', 'ik2', 's2', 'default', 1, 'queued', 1); UPDATE runs SET status='completed' WHERE run_id='r-done'; UPDATE runs SET status='reconcile_required' WHERE run_id='r-rec'`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().ExecContext(ctx, "UPDATE runs SET status = 'running' WHERE run_id = 'r-done'"); err == nil {
		t.Fatal("#116 DB trigger failed to block completed -> running")
	}
	if _, err := st.DB().ExecContext(ctx, "UPDATE runs SET status = 'completed' WHERE run_id = 'r-rec'"); err == nil {
		t.Fatal("#116 DB trigger failed to block reconcile_required -> completed")
	}
	if _, err := st.DB().ExecContext(ctx, "UPDATE runs SET status = 'cancelled' WHERE run_id = 'r-rec'"); err != nil {
		t.Fatalf("#116 reconcile_required -> cancelled should succeed: %v", err)
	}
}

// TestIssue121_EnrollmentTicketBindsDeviceKind proves #121:
// an enrolling client cannot self-upgrade a desktop_cli enrollment ticket to smartphone_pwa.
func TestIssue121_EnrollmentTicketBindsDeviceKind(t *testing.T) {
	rig := newAPITestRig(t)
	_, sessRes, _ := rig.callJSON(http.MethodPost, "/api/v1/auth/session", map[string]any{"principal_id": "human:owner"}, nil)
	sessTok := sessRes["session_token"].(string)

	_, enrRes, _ := rig.callJSON(http.MethodPost, "/api/v1/devices/enroll", map[string]any{
		"device_kind": "desktop_cli", "biometric_capable": true, "visual_diff_capable": true,
	}, nil)
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pemStr := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))

	c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/devices", map[string]any{
		"enrollment_code": enrRes["enrollment_code"],
		"device_id":       "dev-121",
		"device_kind":     "smartphone_pwa", // Attempting client self-upgrade!
		"device_label":    "Spoofed PWA",
		"public_key_pem":  pemStr,
	}, map[string]string{"Authorization": "Bearer " + sessTok, "Origin": rig.ts.URL})
	if c != http.StatusForbidden {
		t.Fatalf("#121 SECURITY BREACH: client upgraded enrollment device_kind desktop_cli -> smartphone_pwa (status=%d)", c)
	}
}

// TestIssue122_ConsultPeerMarksDispatchedBeforeHTTP proves #122:
// external_effects transitions to dispatched_unknown BEFORE the HTTP request runs.
func TestIssue122_ConsultPeerMarksDispatchedBeforeHTTP(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.BootstrapProject(ctx, store.BootstrapParams{
		ProjectID: "p122", RootPath: t.TempDir(), OwnerID: "human:owner",
		InferenceEgress: "cloud_allowed", ChannelEgress: "standard",
	}); err != nil {
		t.Fatal(err)
	}
	var observedStatus string
	mockPeer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = st.DB().QueryRowContext(ctx, "SELECT status FROM external_effects ORDER BY updated_at DESC LIMIT 1").Scan(&observedStatus)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"qwen4","choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	defer mockPeer.Close()
	peers := run.DefaultPeerRegistry()
	p := peers["local-qwen4"]
	p.Endpoint.BaseURL = mockPeer.URL + "/v1"
	peers["local-qwen4"] = p

	if _, err := run.ConsultPeer(ctx, st, capability.NewClient(5*time.Second, 5*time.Second), peers, run.ConsultRequest{
		ProjectID: "p122", PeerKey: "local-qwen4", Prompt: "hi",
	}); err != nil {
		t.Fatalf("ConsultPeer failed: %v", err)
	}
	if observedStatus != "dispatched_unknown" {
		t.Fatalf("#122 expected effect status='dispatched_unknown' during HTTP call, got %q", observedStatus)
	}
}

// TestIssue124_CancelDoesNotRefundInFlightNonChainReservation proves #124:
// cancelling a run with an active non-chain reservation and 0 canceled prepared effects
// keeps the reservation 'reserved' so late SettleReservation succeeds cleanly.
func TestIssue124_CancelDoesNotRefundInFlightNonChainReservation(t *testing.T) {
	rig := newAPITestRig(t)
	ctx := context.Background()
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/runs", map[string]any{"run_id": "r-124", "prompt": "hi"}, nil)
	if err := rig.srv.Store.Reserve6Tier(ctx, store.ReserveRequest{
		ReservationID: "res-124", ProjectID: rig.srv.ProjectID, RunID: "r-124",
		PrincipalID: "human:owner", EndpointID: "or", Model: "m", ReserveMicroUSD: 1000,
	}); err != nil {
		t.Fatal(err)
	}
	c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/runs/r-124/cancel", map[string]any{"reason": "user_stop"}, nil)
	if c != http.StatusOK {
		t.Fatalf("cancel failed: %d", c)
	}
	if err := rig.srv.Store.SettleReservation(ctx, "res-124", 400, 10, 20, 50, false); err != nil {
		t.Fatalf("#124 in-flight non-chain reservation was prematurely refunded on cancel: %v", err)
	}
}

// TestIssue126_WildcardBindAddrWebAuthnOrigin proves #126:
// wildcard 0.0.0.0:8420 bind allows loopback r.Host origin while rejecting evil.example.
func TestIssue126_WildcardBindAddrWebAuthnOrigin(t *testing.T) {
	srv := &Server{Auth: NewAuthManager("tok")}
	srv.Auth.BindAddr = "0.0.0.0:8420"
	rOK := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8420/api/v1/approvals/a1", nil)
	if got := srv.expectedWebAuthnOrigin(rOK); got != "http://127.0.0.1:8420" {
		t.Fatalf("#126 expected http://127.0.0.1:8420 for wildcard bind, got %q", got)
	}
	rBad := httptest.NewRequest(http.MethodPost, "http://evil.example:8420/api/v1/approvals/a1", nil)
	if got := srv.expectedWebAuthnOrigin(rBad); got != "" {
		t.Fatalf("#126 expected empty origin for evil.example, got %q", got)
	}
}
