package store

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"

	"github.com/tjm8874/LeanRein/internal/principal"
)

// WebAuthnAssertion holds a W3C WebAuthn Level 3 assertion (`authenticatorData` + `clientDataJSON` + signature) (#1).
type WebAuthnAssertion struct {
	RPID              string `json:"rp_id"`
	ExpectedRPID      string `json:"expected_rp_id,omitempty"`
	ExpectedOrigin    string `json:"expected_origin,omitempty"`
	ExpectedDiffSHA   string `json:"expected_diff_sha256,omitempty"`
	AuthenticatorData []byte `json:"authenticator_data"`
	ClientDataJSON    []byte `json:"client_data_json"`
	Signature         []byte `json:"signature"`
	DisplayedDiffSHA  string `json:"displayed_diff_sha256,omitempty"`
}

// BuildWebAuthnAssertion constructs a W3C WebAuthn Level 3 assertion payload for authenticators and tests.
func BuildWebAuthnAssertion(rpID, origin string, signCount uint32, userPresent, userVerified bool, challengeMsg []byte) (authData, clientData, signedPayload []byte) {
	rpHash := sha256.Sum256([]byte(rpID))
	var flags byte
	if userPresent {
		flags |= 0x01 // UP
	}
	if userVerified {
		flags |= 0x04 // UV
	}
	authData = make([]byte, 37)
	copy(authData[0:32], rpHash[:])
	authData[32] = flags
	binary.BigEndian.PutUint32(authData[33:37], signCount)

	chalB64 := base64.RawURLEncoding.EncodeToString(challengeMsg)
	cdMap := map[string]any{
		"type":      "webauthn.get",
		"challenge": chalB64,
		"origin":    origin,
	}
	clientData, _ = json.Marshal(cdMap)
	cdHash := sha256.Sum256(clientData)
	signedPayload = append(append([]byte(nil), authData...), cdHash[:]...)
	return authData, clientData, signedPayload
}

func verifyWebAuthnUVAssertion(pubKey any, expectedChallengeMsg []byte, scope, expectedSummarySHA string, prevSignCount uint32, wa *WebAuthnAssertion) (uint32, error) {
	if len(wa.AuthenticatorData) < 37 {
		return 0, fmt.Errorf("%w: authenticatorData < 37 bytes", ErrWebAuthnUVRequired)
	}
	rpID := strings.TrimSpace(wa.RPID)
	if rpID == "" {
		rpID = "localhost"
	}
	// (#43, #57) Always bind RPID and Origin even on direct store-layer calls
	wantRP := strings.TrimSpace(wa.ExpectedRPID)
	if wantRP == "" {
		wantRP = "localhost"
	}
	if rpID != wantRP && !(wantRP == "localhost" && rpID == "127.0.0.1") && !(wantRP == "127.0.0.1" && rpID == "localhost") {
		return 0, fmt.Errorf("%w: rp_id %q does not match server RP %q", ErrWebAuthnUVRequired, rpID, wantRP)
	}
	expectedRPHash := sha256.Sum256([]byte(rpID))
	if string(wa.AuthenticatorData[0:32]) != string(expectedRPHash[:]) {
		return 0, fmt.Errorf("%w: authenticatorData rpIdHash mismatch for %q", ErrWebAuthnUVRequired, rpID)
	}
	flags := wa.AuthenticatorData[32]
	const flagUP = 0x01
	const flagUV = 0x04
	if (flags&flagUP) == 0 || (flags&flagUV) == 0 {
		return 0, fmt.Errorf("%w: flags=0x%02x missing UP(0x01) or UV(0x04)", ErrWebAuthnUVRequired, flags)
	}
	signCount := binary.BigEndian.Uint32(wa.AuthenticatorData[33:37])
	if (prevSignCount > 0 || signCount > 0) && signCount <= prevSignCount {
		return 0, fmt.Errorf("%w: WebAuthn signCount replay/clone detected (%d <= %d)", ErrWebAuthnUVRequired, signCount, prevSignCount)
	}

	var cd struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Origin    string `json:"origin"`
	}
	if err := json.Unmarshal(wa.ClientDataJSON, &cd); err != nil {
		return 0, fmt.Errorf("%w: invalid clientDataJSON: %v", ErrWebAuthnUVRequired, err)
	}
	if cd.Type != "webauthn.get" {
		return 0, fmt.Errorf("%w: clientData.type=%q != webauthn.get", ErrWebAuthnUVRequired, cd.Type)
	}
	if wa.ExpectedOrigin != "" {
		if cd.Origin != wa.ExpectedOrigin {
			return 0, fmt.Errorf("%w: clientData.origin=%q != %q", ErrWebAuthnUVRequired, cd.Origin, wa.ExpectedOrigin)
		}
	} else {
		// (#77) Strict URL hostname equality prevents prefix spoofing like http://localhost.attacker.example
		u, uErr := url.Parse(cd.Origin)
		host := ""
		if uErr == nil {
			host = strings.ToLower(u.Hostname())
		}
		hostOK := uErr == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Path == "" && u.User == nil &&
			(host == strings.ToLower(rpID) || (rpID == "localhost" && host == "127.0.0.1") || (rpID == "127.0.0.1" && host == "localhost"))
		if !hostOK {
			return 0, fmt.Errorf("%w: untrusted clientData.origin %q for rp_id %q", ErrWebAuthnUVRequired, cd.Origin, rpID)
		}
	}
	wantChal := base64.RawURLEncoding.EncodeToString(expectedChallengeMsg)
	if cd.Challenge != wantChal {
		return 0, fmt.Errorf("%w: clientData.challenge mismatch", ErrWebAuthnUVRequired)
	}
	if scope == string(principal.ScopeTrustCoreOverride) {
		// (#57) Exact diff SHA match when bound; no OR-fallback to agent summary_sha256
		wantDiff := expectedSummarySHA
		if wa.ExpectedDiffSHA != "" {
			wantDiff = wa.ExpectedDiffSHA
		}
		if wa.DisplayedDiffSHA == "" || wa.DisplayedDiffSHA != wantDiff {
			return 0, fmt.Errorf("%w: displayed_diff_sha256 mismatch", ErrWebAuthnUVRequired)
		}
	}

	cdHash := sha256.Sum256(wa.ClientDataJSON)
	signedData := append(append([]byte(nil), wa.AuthenticatorData...), cdHash[:]...)
	if err := verifySignature(pubKey, signedData, wa.Signature); err != nil {
		return 0, fmt.Errorf("WebAuthn assertion signature invalid: %w", err)
	}
	return signCount, nil
}

func parseDevicePublicKey(pemStr string) (any, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("PEM decode failed")
	}
	return x509.ParsePKIXPublicKey(block.Bytes)
}

type ecdsaRawSig struct {
	R, S *big.Int
}

func verifySignature(pub any, msg, sig []byte) error {
	switch k := pub.(type) {
	case ed25519.PublicKey:
		if !ed25519.Verify(k, msg, sig) {
			return errors.New("ed25519 signature mismatch")
		}
		return nil
	case *ecdsa.PublicKey:
		var parsed ecdsaRawSig
		rest, err := asn1.Unmarshal(sig, &parsed)
		if err != nil || len(rest) > 0 || parsed.R == nil || parsed.S == nil {
			return errors.New("malformed ASN.1 DER ECDSA signature")
		}
		if parsed.R.Sign() <= 0 || parsed.S.Sign() <= 0 {
			return errors.New("non-positive ECDSA r/s")
		}
		// Enforce canonical low-S (`s <= N/2`) to prevent ECDSA signature malleability (#24-6)
		halfOrder := new(big.Int).Rsh(k.Curve.Params().N, 1)
		if parsed.S.Cmp(halfOrder) > 0 {
			return ErrNonCanonicalECDSA
		}
		digest := sha256.Sum256(msg)
		if !ecdsa.Verify(k, digest[:], parsed.R, parsed.S) {
			return errors.New("ecdsa signature mismatch")
		}
		return nil
	default:
		return fmt.Errorf("unsupported public key type %T", pub)
	}
}
