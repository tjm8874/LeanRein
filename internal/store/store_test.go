package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/tjm8874/LeanRein/internal/policy"
	"github.com/tjm8874/LeanRein/internal/principal"
)

func generateEd25519PEM(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	return string(pemBytes), priv
}

func TestKernelDDLTrigramBudgetAndBiometricChallenge(t *testing.T) {
	ctx := context.Background()
	st, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open(:memory:) failed: %v", err)
	}
	defer st.Close()

	reg, tot, trg, err := st.SchemaCounts(ctx)
	if err != nil || reg != policy.CanonicalRegularTables || tot != policy.CanonicalTotalTables || trg != policy.CanonicalTriggers {
		t.Fatalf("unexpected counts (%d, %d, %d), err=%v", reg, tot, trg, err)
	}

	if err := st.BootstrapProject(ctx, BootstrapParams{
		ProjectID:            "proj1",
		ProjectName:          "LeanRein Test",
		RootPath:             "/tmp/leanrein-test-proj1",
		OwnerID:              "human:owner",
		InferenceEgress:      "cloud_allowed",
		ChannelEgress:        "standard",
		ProjectDailyMicroUSD: 100,
	}); err != nil {
		t.Fatalf("BootstrapProject failed: %v", err)
	}

	// 1. Verify Japanese trigram FTS5 works in pure-Go modernc.org/sqlite!
	if _, err := st.DB().ExecContext(ctx,
		`INSERT INTO events(event_id, session_id, run_id, origin_event_id, turn_seq, kind, endpoint_id, parts_json, text_content, created_at)
		 VALUES (1, 'sess-proj1', NULL, NULL, 1, 'user_msg', NULL, '[]', '純Goバイナリから日本語trigram全文検索と形式証明を検証する', 1000)`,
	); err != nil {
		t.Fatalf("insert event: %v", err)
	}
	var ftsHits int
	if err := st.DB().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM events_fts WHERE events_fts MATCH '形式証明'",
	).Scan(&ftsHits); err != nil || ftsHits != 1 {
		t.Fatalf("Japanese trigram FTS5 failed: hits=%d, err=%v", ftsHits, err)
	}

	// 2. Verify 6-Tier Budget blocks parallel unsettled overrun (60 + 60 > 100)!
	caps := SixTierCaps{OwnerDailyMicroUSD: 100, ProjectDailyMicroUSD: 100, StepMaxMicroUSD: 80}
	if err := st.Reserve6Tier(ctx, ReserveRequest{
		ReservationID: "res-a", ProjectID: "proj1", PrincipalID: "human:owner",
		EndpointID: "openrouter", Model: "grok", ReserveMicroUSD: 60, Caps: caps,
	}); err != nil {
		t.Fatalf("first 60 reservation should succeed: %v", err)
	}
	if err := st.Reserve6Tier(ctx, ReserveRequest{
		ReservationID: "res-b", ProjectID: "proj1", PrincipalID: "human:owner",
		EndpointID: "openrouter", Model: "gpt", ReserveMicroUSD: 60, Caps: caps,
	}); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("expected ErrBudgetExceeded on parallel unsettled 60+60>100, got %v", err)
	}
	// Settle res-a at actual=30 -> remaining is 70, so res-b (60) now succeeds!
	if err := st.SettleReservation(ctx, "res-a", 30, 120, 80, 45, false); err != nil {
		t.Fatalf("SettleReservation: %v", err)
	}
	if err := st.Reserve6Tier(ctx, ReserveRequest{
		ReservationID: "res-b", ProjectID: "proj1", PrincipalID: "human:owner",
		EndpointID: "openrouter", Model: "gpt", ReserveMicroUSD: 60, Caps: caps,
	}); err != nil {
		t.Fatalf("reservation after settlement should succeed: %v", err)
	}

	// 3. Verify 2-Axis Egress blocks external cloud peer_dispatch in loopback_only project!
	if err := st.BootstrapProject(ctx, BootstrapParams{
		ProjectID:       "proj-airgap",
		RootPath:        "/tmp/leanrein-airgap",
		OwnerID:         "human:owner",
		InferenceEgress: "loopback_only",
		ChannelEgress:   "none",
	}); err != nil {
		t.Fatalf("bootstrap airgap: %v", err)
	}
	if _, err := st.PreparePeerDispatch(ctx, PeerDispatchSpec{
		EffectID: "eff-leak", ProjectID: "proj-airgap", SessionID: "sess-proj-airgap",
		ConnectorID: "openrouter-grok", TargetPeerID: "agent:or-grok",
		IdempotencyKey: "ik-leak", PayloadJSON: `{"q":"secret"}`,
	}); err == nil {
		t.Fatalf("expected SQLite 2-axis egress trigger to block cloud peer_dispatch in loopback_only project!")
	}

	// 4. Verify Ed25519 biometric paired devices, 1-time challenge approval, visual_diff guard & replay block!
	phonePEM, phonePriv := generateEd25519PEM(t)
	charmPEM, charmPriv := generateEd25519PEM(t)
	if err := st.PairDevice(ctx, DeviceRegistration{
		DeviceID: "dev-phone", PrincipalID: "human:owner", DeviceKind: "smartphone_pwa",
		DeviceLabel: "FaceID Phone", PublicKeyPEM: phonePEM, BiometricCapable: true, VisualDiffCapable: true,
	}); err != nil {
		t.Fatalf("PairDevice phone: %v", err)
	}
	if err := st.PairDevice(ctx, DeviceRegistration{
		DeviceID: "dev-charm", PrincipalID: "human:owner", DeviceKind: "biometric_wearable",
		DeviceLabel: "Finger Charm", PublicKeyPEM: charmPEM, BiometricCapable: true, VisualDiffCapable: false,
	}); err != nil {
		t.Fatalf("PairDevice charm: %v", err)
	}

	// Trust-core override via screenless wearable must fail even with WebAuthn UV=1!
	if err := st.CreatePendingApproval(ctx, PendingApprovalReq{
		ApprovalID: "ap-tc", ProjectID: "proj1", RequestedBy: "human:owner",
		ActionScope: principal.ScopeTrustCoreOverride, ToolName: "edit",
		SideEffectClass: principal.EffectDestructive, TargetResource: "ci/trust_core.paths",
		CanonicalArgsHash: "hash-tc", CommandPreview: "diff trust_core", RiskScoreBps: 9500,
	}); err != nil {
		t.Fatalf("CreatePendingApproval: %v", err)
	}
	cpCharm, err := st.IssueChallenge(ctx, "ch-charm-tc", "ap-tc", "dev-charm", 120)
	if err != nil {
		t.Fatal(err)
	}
	adC, cdC, spC := BuildWebAuthnAssertion("localhost", "http://localhost:8420", 1, true, true, cpCharm.SigningMessage())
	sigCharm := ed25519.Sign(charmPriv, spC)
	if _, err := st.ApproveWithDeviceProof(ctx, "ap-tc", "human:owner", "dev-charm", "ch-charm-tc", nil, &WebAuthnAssertion{
		RPID: "localhost", ExpectedOrigin: "http://localhost:8420", HardwareAttested: true, AuthenticatorData: adC, ClientDataJSON: cdC, Signature: sigCharm, DisplayedDiffSHA: cpCharm.SummarySHA256,
	}); err == nil {
		t.Fatalf("expected trust_core_override on non-visual_diff wearable to be rejected!")
	}

	// Plain key possession without WebAuthn UV assertion MUST fail on >=7500 bps (#1)!
	cpPhone, err := st.IssueChallenge(ctx, "ch-phone-tc", "ap-tc", "dev-phone", 120)
	if err != nil {
		t.Fatal(err)
	}
	rawSigPhone := ed25519.Sign(phonePriv, cpPhone.SigningMessage())
	if _, err := st.ApproveWithDeviceProof(ctx, "ap-tc", "human:owner", "dev-phone", "ch-phone-tc", rawSigPhone, nil); !errors.Is(err, ErrWebAuthnUVRequired) {
		t.Fatalf("expected plain key signature to fail with ErrWebAuthnUVRequired, got %v", err)
	}

	// Approving trust_core_override with FaceID phone WebAuthn UV=1 + matching DisplayedDiffSHA succeeds!
	adP, cdP, spP := BuildWebAuthnAssertion("localhost", "http://localhost:8420", 1, true, true, cpPhone.SigningMessage())
	waSigPhone := ed25519.Sign(phonePriv, spP)
	assurance, err := st.ApproveWithDeviceProof(ctx, "ap-tc", "human:owner", "dev-phone", "ch-phone-tc", nil, &WebAuthnAssertion{
		RPID: "localhost", ExpectedOrigin: "http://localhost:8420", HardwareAttested: true, AuthenticatorData: adP, ClientDataJSON: cdP, Signature: waSigPhone, DisplayedDiffSHA: cpPhone.SummarySHA256,
	})
	if err != nil || assurance != "hardware_biometric_visual_diff" {
		t.Fatalf("ApproveWithDeviceProof phone failed: assurance=%s err=%v", assurance, err)
	}

	// Replay of consumed challenge ch-phone-tc on a second approval must fail!
	if err := st.CreatePendingApproval(ctx, PendingApprovalReq{
		ApprovalID: "ap-tc-2", ProjectID: "proj1", RequestedBy: "human:owner",
		ActionScope: principal.ScopeTrustCoreOverride, ToolName: "edit",
		SideEffectClass: principal.EffectDestructive, TargetResource: "ci/trust_core.paths",
		CanonicalArgsHash: "hash-tc", CommandPreview: "diff trust_core", RiskScoreBps: 9500,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ApproveWithDeviceProof(ctx, "ap-tc-2", "human:owner", "dev-phone", "ch-phone-tc", nil, &WebAuthnAssertion{
		RPID: "localhost", ExpectedOrigin: "http://localhost:8420", HardwareAttested: true, AuthenticatorData: adP, ClientDataJSON: cdP, Signature: waSigPhone, DisplayedDiffSHA: cpPhone.SummarySHA256,
	}); err == nil {
		t.Fatalf("expected consumed 1-time challenge replay to fail!")
	}

	// 5. (#16) VerifyKernelIntegrity & Open fail closed when a trigger is dropped OR replaced with a no-op trigger!
	dbFile := filepath.Join(t.TempDir(), "state.db")
	diskSt, err := Open(dbFile)
	if err != nil {
		t.Fatal(err)
	}
	_ = diskSt.Close()

	rawDB, err := sql.Open("sqlite", dbFile)
	if err != nil {
		t.Fatal(err)
	}
	// Replace an existing security trigger with a fake no-op trigger keeping count==48!
	var trigName, tblName string
	if err := rawDB.QueryRow("SELECT name, tbl_name FROM sqlite_master WHERE type='trigger' ORDER BY name ASC LIMIT 1").Scan(&trigName, &tblName); err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.Exec("DROP TRIGGER " + trigName + "; CREATE TRIGGER " + trigName + " BEFORE UPDATE ON " + tblName + " BEGIN SELECT 1; END;"); err != nil {
		t.Fatal(err)
	}
	_ = rawDB.Close()

	if tamperedSt, err := Open(dbFile); err == nil {
		_ = tamperedSt.Close()
		t.Fatalf("SECURITY BREACH (#16): Open succeeded on DB with tampered trigger body!")
	}
}

// Gate 1G L3 & #92: verify golden release DBs (v1.1.0, v1.2.0, v1.3.2, v1.4.0) migrate
// cleanly on first Open AND reopen cleanly on second Open, while tampered DBs roll back.
func TestGoldenReleaseDBMigration_V110ToV140(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		tag    string
		migVer int
	}{
		{"v1.1.0", 95},
		{"v1.2.0", 120},
		{"v1.3.2", 121},
		{"v1.4.0", 140},
		{"v1.7.0", 150},
		{"v1.8.0", 180},
	}
	for _, tc := range cases {
		sqlBytes, err := os.ReadFile(filepath.Join("..", "..", "tests", "golden_schemas", tc.tag+".sql"))
		if err != nil {
			t.Fatalf("read golden schema %s: %v", tc.tag, err)
		}
		dbPath := filepath.Join(t.TempDir(), tc.tag+".db")
		raw, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := raw.Exec(string(sqlBytes)); err != nil {
			_ = raw.Close()
			t.Fatalf("apply golden %s: %v", tc.tag, err)
		}
		if _, err := raw.Exec("INSERT INTO schema_migrations(version, applied_at) VALUES (?, 1)", tc.migVer); err != nil {
			_ = raw.Close()
			t.Fatalf("seed migration %s: %v", tc.tag, err)
		}
		_ = raw.Close()

		// First Open migrates atomically & verifies canonical digest
		st1, err := Open(dbPath)
		if err != nil {
			t.Fatalf("[%s] 1st Open failed: %v", tc.tag, err)
		}
		reg, tot, trg, _, err := st1.VerifyKernelIntegrity(ctx)
		if err != nil || reg != policy.CanonicalRegularTables || tot != policy.CanonicalTotalTables || trg != policy.CanonicalTriggers {
			_ = st1.Close()
			t.Fatalf("[%s] post-migration integrity failed: (%d,%d,%d) err=%v", tc.tag, reg, tot, trg, err)
		}
		_ = st1.Close()

		// Second Open must succeed cleanly with zero drift
		st2, err := Open(dbPath)
		if err != nil {
			t.Fatalf("[%s] 2nd Open failed: %v", tc.tag, err)
		}
		_ = st2.Close()
	}
}
