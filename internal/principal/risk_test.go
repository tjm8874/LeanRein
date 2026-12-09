package principal

import "testing"

func TestZeroApprovalFatigueAndMonotonicTaint(t *testing.T) {
	// Monotonic taint escalation
	if got := EscalateTaint(TaintExternal, TaintRepoPinned); got != TaintExternal {
		t.Fatalf("taint downgraded to %s", got)
	}
	if got := EscalateTaint(TaintNone, TaintRepoPinned); got != TaintRepoPinned {
		t.Fatalf("expected repo_pinned, got %s", got)
	}

	// Worktree write_local stays 1500 (< 2500 auto-allow) across all taint classes
	for _, tc := range []TaintClass{TaintNone, TaintRepoPinned, TaintExternal} {
		score := ComputeRiskBps(ScopeToolCall, EffectWriteLocal, tc, true, false)
		if score != 1500 {
			t.Fatalf("expected 1500 bps for worktree write_local under taint=%s, got %d", tc, score)
		}
	}

	// Merge, Release, and Trust-Core Override floors
	if s := ComputeRiskBps(ScopeSCMMerge, EffectWriteExternal, TaintNone, false, false); s < 7500 {
		t.Fatalf("scm_merge must be >= 7500, got %d", s)
	}
	if s := ComputeRiskBps(ScopeSCMRelease, EffectWriteExternal, TaintNone, false, false); s < 7500 {
		t.Fatalf("scm_release must be >= 7500, got %d", s)
	}
	tcScore := ComputeRiskBps(ScopeTrustCoreOverride, EffectDestructive, TaintNone, false, true)
	if tcScore < 9500 || MaxIdleExpirySec(tcScore) != 900 {
		t.Fatalf("trust_core_override expected >=9500 & 900s idle expiry, got %d / %ds", tcScore, MaxIdleExpirySec(tcScore))
	}
}

func TestForbiddenSecretPaths(t *testing.T) {
	blocked := []string{".env", ".env.local", "config/.env.prod", "secrets/api.txt", "../outside.go", "/etc/passwd", "certs/dev.pem", ".leanrein/state.db", ".git/config"}
	for _, p := range blocked {
		if !IsForbiddenSecretPath(p) {
			t.Fatalf("expected %q to be blocked", p)
		}
	}
	allowed := []string{"README.md", "internal/config/config.go", "spec/LeanRein.lean"}
	for _, p := range allowed {
		if IsForbiddenSecretPath(p) {
			t.Fatalf("expected %q to be allowed", p)
		}
	}
}
