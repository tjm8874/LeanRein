package api

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/tjm8874/LeanRein/internal/store"
)

// TestV101_AuthDNSRebindingWebAuthnChallengeIdleRiskAndBudget verifies Issues:
// #1, #2, #3, #4, #14, #15, #21, and #24 (items 4, 5, 6).
func TestV101_AuthDNSRebindingWebAuthnChallengeIdleRiskAndBudget(t *testing.T) {
	rig := newAPITestRig(t)

	// --- Issue #15: Unauthenticated API & /api/v1/mcp rejected (401), DNS rebinding Host rejected (403) ---
	for _, path := range []string{"/api/v1/status", "/api/v1/devices", "/api/v1/approvals", "/api/v1/mcp"} {
		if c, _, _ := rig.callJSON(http.MethodGet, path, nil, map[string]string{"Authorization": ""}); c != http.StatusUnauthorized {
			t.Fatalf("expected 401 on unauthenticated %s, got %d", path, c)
		}
	}
	// DNS Rebinding: matching Host and Origin to attacker.example:18420 MUST still be rejected 403!
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/sandbox/exec", map[string]any{
		"command": []string{"/bin/echo", "pwn"},
	}, map[string]string{
		"Host":   "attacker.example:18420",
		"Origin": "http://attacker.example:18420",
	}); c != http.StatusForbidden {
		t.Fatalf("DNS rebinding attack was not blocked! got %d", c)
	}

	// Browser session_token requires Origin header on state mutations & cannot self-pair devices (#15, #24-4)
	_, sessRes, _ := rig.callJSON(http.MethodPost, "/api/v1/auth/session", map[string]any{"principal_id": "human:owner"}, nil)
	sessTok := sessRes["session_token"].(string)
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/approvals", map[string]any{"target_resource": "x"}, map[string]string{
		"Authorization": "Bearer " + sessTok, // missing Origin header!
	}); c != http.StatusForbidden {
		t.Fatalf("expected 403 on browser session_token mutation without Origin, got %d", c)
	}
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/devices", map[string]any{"device_label": "rogue"}, map[string]string{
		"Authorization": "Bearer " + sessTok,
		"Origin":        rig.ts.URL,
	}); c != http.StatusForbidden {
		t.Fatalf("expected 403 when session_token tries to pair device without enrollment_code, got %d", c)
	}

	// --- Issue #1 & #24-6: P-256 & Ed25519 plain key possession -> device_key only (<7500), UV=0 rejected, high-S ECDSA rejected ---
	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecDER, _ := x509.MarshalPKIXPublicKey(&ecPriv.PublicKey)
	ecPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ecDER}))

	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	edDER, _ := x509.MarshalPKIXPublicKey(edPub)
	edPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: edDER}))

	_, enrRes, _ := rig.callJSON(http.MethodPost, "/api/v1/devices/enroll", map[string]any{
		"device_kind": "smartphone_pwa", "biometric_capable": true, "visual_diff_capable": true,
	}, nil)
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/devices", map[string]any{
		"enrollment_code": enrRes["enrollment_code"],
		"device_id":       "dev-p256", "device_kind": "smartphone_pwa", "device_label": "P-256 Phone",
		"public_key_pem": ecPEM,
	}, map[string]string{"Authorization": "Bearer " + sessTok, "Origin": rig.ts.URL}); c != http.StatusCreated {
		t.Fatalf("enrollment_code pairing failed: %d", c)
	}
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/devices", map[string]any{
		"device_id": "dev-ed", "device_kind": "smartphone_pwa", "device_label": "Ed25519 Phone",
		"public_key_pem": edPEM, "biometric_capable": true, "visual_diff_capable": true,
	}, nil)

	// Issue #21: Destructive tool_call requesting risk_score_bps=0 MUST be clamped up to >=7500 by server!
	lowZero := 0
	_, destAppr, _ := rig.callJSON(http.MethodPost, "/api/v1/approvals", map[string]any{
		"approval_id": "ap-dest", "action_scope": "tool_call", "side_effect_class": "destructive",
		"target_resource": "rm -rf /tmp/x", "risk_score_bps": lowZero,
	}, nil)
	if int(destAppr["risk_score_bps"].(float64)) < 7500 {
		t.Fatalf("Issue #21 regression: destructive risk_score_bps was lowered to %v", destAppr["risk_score_bps"])
	}
	// Plain P-256 signature & plain Ed25519 signature & WebAuthn UV=0 MUST all fail on >=7500 (#1)!
	_, chP256, _ := rig.callJSON(http.MethodPost, "/api/v1/approvals/ap-dest/challenge", map[string]any{"device_id": "dev-p256"}, nil)
	rawP256 := signECDSALowS(t, ecPriv, []byte(chP256["signing_message"].(string)))
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/approvals/ap-dest", map[string]any{
		"device_id": "dev-p256", "challenge_id": chP256["challenge"].(map[string]any)["challenge_id"],
		"signature_hex": hex.EncodeToString(rawP256),
	}, nil); c != http.StatusConflict {
		t.Fatalf("P-256 plain key possession must NOT approve >=7500: got %d", c)
	}
	// WebAuthn with UV=false (UP=true, UV=false) MUST fail!
	adNoUV, cdNoUV, spNoUV := store.BuildWebAuthnAssertion("localhost", rig.ts.URL, 1, true, false, []byte(chP256["signing_message"].(string)))
	sigNoUV := signECDSALowS(t, ecPriv, spNoUV)
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/approvals/ap-dest", map[string]any{
		"device_id": "dev-p256", "challenge_id": chP256["challenge"].(map[string]any)["challenge_id"],
		"webauthn_assertion": map[string]any{
			"rp_id": "localhost", "authenticator_data_b64": base64.StdEncoding.EncodeToString(adNoUV),
			"client_data_json_b64": base64.StdEncoding.EncodeToString(cdNoUV), "signature_hex": hex.EncodeToString(sigNoUV),
		},
	}, nil); c != http.StatusConflict {
		t.Fatalf("WebAuthn assertion without UV=1 must fail: got %d", c)
	}
	// Malleable high-S ECDSA signature MUST fail (#24-6)!
	adUV, cdUV, spUV := store.BuildWebAuthnAssertion("localhost", rig.ts.URL, 1, true, true, []byte(chP256["signing_message"].(string)))
	digest := sha256.Sum256(spUV)
	rVal, sVal, _ := ecdsa.Sign(rand.Reader, ecPriv, digest[:])
	halfN := new(big.Int).Rsh(ecPriv.Curve.Params().N, 1)
	if sVal.Cmp(halfN) <= 0 {
		sVal = new(big.Int).Sub(ecPriv.Curve.Params().N, sVal) // force malleable high-S > N/2
	}
	highSDER, _ := asn1.Marshal(struct{ R, S *big.Int }{rVal, sVal})
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/approvals/ap-dest", map[string]any{
		"device_id": "dev-p256", "challenge_id": chP256["challenge"].(map[string]any)["challenge_id"],
		"webauthn_assertion": map[string]any{
			"rp_id": "localhost", "authenticator_data_b64": base64.StdEncoding.EncodeToString(adUV),
			"client_data_json_b64": base64.StdEncoding.EncodeToString(cdUV), "signature_hex": hex.EncodeToString(highSDER),
		},
	}, nil); c != http.StatusConflict {
		t.Fatalf("malleable high-S ECDSA signature must be rejected: got %d", c)
	}

	// --- Issue #2 & #24-5: Cross-approval challenge substitution on identical attributes (<7500 & >=7500) blocked! ---
	for _, id := range []string{"ap-twin-a", "ap-twin-b"} {
		_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/approvals", map[string]any{
			"approval_id": id, "action_scope": "peer_egress", "side_effect_class": "write_external",
			"target_resource": "same-target", "canonical_args_hash": "same-hash", "command_preview": "same-preview",
		}, nil)
	}
	_, chTwinA, _ := rig.callJSON(http.MethodPost, "/api/v1/approvals/ap-twin-a/challenge", map[string]any{"device_id": "dev-ed"}, nil)
	sigTwinA := ed25519.Sign(edPriv, []byte(chTwinA["signing_message"].(string)))
	chalTwinAID := chTwinA["challenge"].(map[string]any)["challenge_id"].(string)
	// Using ap-twin-a's challenge on ap-twin-b MUST fail (409)!
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/approvals/ap-twin-b", map[string]any{
		"device_id": "dev-ed", "challenge_id": chalTwinAID, "signature_hex": hex.EncodeToString(sigTwinA),
	}, nil); c != http.StatusConflict {
		t.Fatalf("Issue #2 regression: challenge for ap-twin-a approved ap-twin-b! status=%d", c)
	}
	// Using ap-twin-a's plain key signature on ap-twin-a (<7500) succeeds with auth_assurance=="device_key" & consumes challenge!
	cOK, okBody, _ := rig.callJSON(http.MethodPost, "/api/v1/approvals/ap-twin-a", map[string]any{
		"device_id": "dev-ed", "challenge_id": chalTwinAID, "signature_hex": hex.EncodeToString(sigTwinA),
	}, nil)
	if cOK != http.StatusOK || okBody["auth_assurance"].(string) != "device_key" {
		t.Fatalf("expected <7500 plain signature to grant device_key, got code=%d body=%+v", cOK, okBody)
	}

	// --- Issue #3: Concurrent/second reject after approve MUST return 409 Conflict matching DB state! ---
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/approvals/ap-twin-a", map[string]any{"decision": "rejected"}, nil); c != http.StatusConflict {
		t.Fatalf("Issue #3 regression: rejecting already-approved row returned %d instead of 409", c)
	}

	// --- Issue #4: Idle deadline expiration enforced at challenge issue & decision time! ---
	nowBase := time.Now()
	rig.st.NowFunc = func() time.Time { return nowBase }
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/approvals", map[string]any{
		"approval_id": "ap-idle", "target_resource": "idle-test", "idle_ttl_sec": 10,
	}, nil)
	// Advance server clock past idle_expires_at (+11s, well before 24h hard_expires_at!)
	rig.st.NowFunc = func() time.Time { return nowBase.Add(11 * time.Second) }
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/approvals/ap-idle/challenge", map[string]any{"device_id": "dev-ed"}, nil); c != http.StatusConflict {
		t.Fatalf("Issue #4 regression: challenge issued after idle_expires_at! got %d", c)
	}
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/approvals/ap-idle", map[string]any{"use_session_token": true}, nil); c != http.StatusConflict {
		t.Fatalf("Issue #4 regression: approval succeeded after idle_expires_at! got %d", c)
	}
	rig.st.NowFunc = nil

	// --- Issue #14: Caller cannot inflate 6-tier budget caps or spoof AccountingDayUTC! ---
	// Server Owner Ceiling & Project Daily are 5,000,000 ($5.00). Caller tries to pass ProjectDailyMicroUSD=999,999,999 and Reserve=6,000,000!
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/budget/reserve", map[string]any{
		"ReservationID":    "res-inflate",
		"ReserveMicroUSD":  6_000_000,
		"AccountingDayUTC": "1999-01-01",
		"Caps":             map[string]any{"OwnerDailyMicroUSD": 999_999_999, "ProjectDailyMicroUSD": 999_999_999, "StepMaxMicroUSD": 999_999_999},
	}, nil); c != http.StatusPaymentRequired {
		t.Fatalf("Issue #14 regression: caller inflated server budget cap! got %d", c)
	}
}
