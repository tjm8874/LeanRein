package api

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/tjm8874/LeanRein/internal/policy"
)

type authPrincipalKey struct{}
type authKindKey struct{}

const (
	AuthKindAdminToken   = "admin_token"
	AuthKindSessionToken = "session_token"
)

type sessionEntry struct {
	PrincipalID string
	ExpiresAt   int64
}

type enrollmentTicket struct {
	PrincipalID       string
	DeviceKind        string // Server-bound device kind so client cannot self-upgrade (#121)
	BiometricCapable  bool
	VisualDiffCapable bool
	ExpiresAt         int64
}

type AuthManager struct {
	mu          sync.Mutex
	adminToken  string
	BindAddr    string // Configured server bind address for WebAuthn origin binding (#107, #113-5)
	sessions    map[string]sessionEntry
	enrollments map[string]enrollmentTicket
}

func NewAuthManager(adminToken string) *AuthManager {
	if strings.TrimSpace(adminToken) == "" {
		adminToken = randomHexToken(32)
	}
	return &AuthManager{
		adminToken:  adminToken,
		sessions:    map[string]sessionEntry{},
		enrollments: map[string]enrollmentTicket{},
	}
}

func LoadOrCreateAdminTokenFile(tokenFilePath string) (string, error) {
	if err := os.MkdirAll(filepath.Dir(tokenFilePath), 0o700); err != nil {
		return "", err
	}
	if raw, err := os.ReadFile(tokenFilePath); err == nil {
		tok := strings.TrimSpace(string(raw))
		if len(tok) >= 32 {
			_ = os.Chmod(tokenFilePath, 0o600)
			return tok, nil
		}
	}
	tok := randomHexToken(32)
	if err := os.WriteFile(tokenFilePath, []byte(tok+"\n"), 0o600); err != nil {
		return "", err
	}
	return tok, nil
}

func randomHexToken(nBytes int) string {
	buf := make([]byte, nBytes)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

func (a *AuthManager) AdminToken() string {
	return a.adminToken
}

func (a *AuthManager) IssueSessionToken(principalID string, ttlSec int64) string {
	if ttlSec <= 0 || ttlSec > 86400 {
		ttlSec = policy.DefaultHardTTLSec
	}
	tok := "lrs_" + randomHexToken(24)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sessions[tok] = sessionEntry{
		PrincipalID: principalID,
		ExpiresAt:   time.Now().Unix() + ttlSec,
	}
	return tok
}

func (a *AuthManager) IssueEnrollmentCode(principalID, deviceKind string, biometricCapable, visualDiffCapable bool, ttlSec int64) string {
	if ttlSec <= 0 || ttlSec > policy.DefaultIdleTTLSec {
		ttlSec = policy.MaxChallengeTTLSec
	}
	if strings.TrimSpace(deviceKind) == "" {
		deviceKind = "desktop_cli"
	}
	code := "lre_" + randomHexToken(16)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.enrollments[code] = enrollmentTicket{
		PrincipalID:       principalID,
		DeviceKind:        deviceKind,
		BiometricCapable:  biometricCapable,
		VisualDiffCapable: visualDiffCapable,
		ExpiresAt:         time.Now().Unix() + ttlSec,
	}
	return code
}

func (a *AuthManager) ConsumeEnrollmentCode(code string) (enrollmentTicket, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	t, ok := a.enrollments[code]
	if !ok {
		return enrollmentTicket{}, false
	}
	delete(a.enrollments, code)
	if time.Now().Unix() > t.ExpiresAt {
		return enrollmentTicket{}, false
	}
	return t, true
}

func (a *AuthManager) AuthenticateRequest(r *http.Request) (principalID, authKind string, ok bool) {
	var tok string
	if hdr := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(hdr), "bearer ") {
		tok = strings.TrimSpace(hdr[7:])
	}
	if tok == "" {
		tok = strings.TrimSpace(r.Header.Get("X-LeanRein-Session"))
	}
	if tok == "" {
		return "", "", false
	}
	if subtle.ConstantTimeCompare([]byte(tok), []byte(a.adminToken)) == 1 {
		return "human:owner", AuthKindAdminToken, true
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	se, exists := a.sessions[tok]
	if !exists {
		return "", "", false
	}
	if time.Now().Unix() > se.ExpiresAt {
		delete(a.sessions, tok)
		return "", "", false
	}
	return se.PrincipalID, AuthKindSessionToken, true
}

func authenticatedPrincipal(ctx context.Context) (string, string) {
	p, _ := ctx.Value(authPrincipalKey{}).(string)
	k, _ := ctx.Value(authKindKey{}).(string)
	return p, k
}

// isAllowedHost prevents DNS-rebinding attacks (`Host: attacker.example:8420`) (#15).
func isAllowedHost(reqHost, configuredBindAddr string) bool {
	h := strings.TrimSpace(reqHost)
	if h == "" {
		return false
	}
	if hostPart, _, err := net.SplitHostPort(h); err == nil {
		h = hostPart
	}
	h = strings.ToLower(strings.Trim(h, "[]"))
	switch h {
	case "127.0.0.1", "localhost", "::1":
		return true
	}
	if configuredBindAddr != "" {
		cfgH := configuredBindAddr
		if ch, _, err := net.SplitHostPort(cfgH); err == nil {
			cfgH = ch
		}
		cfgH = strings.ToLower(strings.Trim(cfgH, "[]"))
		if cfgH != "" && cfgH != "0.0.0.0" && cfgH != "::" && h == cfgH {
			return true
		}
	}
	return false
}
