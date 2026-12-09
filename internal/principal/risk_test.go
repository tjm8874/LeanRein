package principal_test

import (
	"encoding/json"
	"testing"

	leanrein "github.com/tjm8874/LeanRein"
	"github.com/tjm8874/LeanRein/internal/config"
	"github.com/tjm8874/LeanRein/internal/principal"
)

type leanOracleFile struct {
	SchemaVersion string `json:"schema_version"`
	RiskVectors   []struct {
		Scope             string `json:"scope"`
		Effect            string `json:"effect"`
		Taint             string `json:"taint"`
		Isolated          bool   `json:"isolated"`
		Sensitive         bool   `json:"sensitive"`
		RiskBps           int    `json:"risk_bps"`
		AutoAllow         bool   `json:"auto_allow"`
		RequiresBiometric bool   `json:"requires_biometric"`
		PlaybookAllowed   bool   `json:"playbook_allowed"`
	} `json:"risk_vectors"`
	ExternalEgressVectors []struct {
		InferenceEgress      string `json:"inference_egress"`
		ChannelEgress        string `json:"channel_egress"`
		ConnectorEnabled     bool   `json:"connector_enabled"`
		AllConsented         bool   `json:"all_consented"`
		ExternalCloudAllowed bool   `json:"external_cloud_allowed"`
	} `json:"external_egress_vectors"`
}

func TestExhaustiveLeanOracleParityAndClosedTypes(t *testing.T) {
	var oracle leanOracleFile
	if err := json.Unmarshal(leanrein.OracleVectorsJSON, &oracle); err != nil {
		t.Fatalf("parse embedded Lean oracle_vectors.leanrein.json: %v", err)
	}
	if len(oracle.RiskVectors) != 480 {
		t.Fatalf("expected 480 exhaustive Lean risk vectors (10*4*3*2*2), got %d", len(oracle.RiskVectors))
	}
	if len(oracle.ExternalEgressVectors) != 36 {
		t.Fatalf("expected 36 exhaustive Lean egress vectors (3*3*2*2), got %d", len(oracle.ExternalEgressVectors))
	}

	// 1. (#23) Exhaustive 480-combination 1-to-1 differential parity between Lean 4 and Go!
	for i, v := range oracle.RiskVectors {
		scope, err := principal.ParseActionScope(v.Scope)
		if err != nil {
			t.Fatalf("vector[%d] ParseActionScope(%q): %v", i, v.Scope, err)
		}
		eff, err := principal.ParseSideEffectClass(v.Effect)
		if err != nil {
			t.Fatalf("vector[%d] ParseSideEffectClass(%q): %v", i, v.Effect, err)
		}
		taint, err := principal.ParseTaintClass(v.Taint)
		if err != nil {
			t.Fatalf("vector[%d] ParseTaintClass(%q): %v", i, v.Taint, err)
		}

		gotBps := principal.ComputeRiskBps(scope, eff, taint, v.Isolated, v.Sensitive)
		if gotBps != v.RiskBps {
			t.Fatalf("Lean/Go risk mismatch on (%s, %s, %s, iso=%v, sens=%v): Go=%d != Lean=%d",
				v.Scope, v.Effect, v.Taint, v.Isolated, v.Sensitive, gotBps, v.RiskBps)
		}
		if (gotBps < 2500) != v.AutoAllow {
			t.Fatalf("auto_allow mismatch on vector[%d]", i)
		}
		if (gotBps >= 7500) != v.RequiresBiometric {
			t.Fatalf("requires_biometric mismatch on vector[%d]", i)
		}
		gotPB := principal.CanAutoApproveViaPlaybook(true, taint, scope)
		if gotPB != v.PlaybookAllowed {
			t.Fatalf("playbook mismatch on (%s, %s): Go=%v != Lean=%v", v.Scope, v.Taint, gotPB, v.PlaybookAllowed)
		}
	}

	// 2. (#23) Exhaustive 36-combination 1-to-1 differential parity for 2-axis Egress dispatch!
	for i, ev := range oracle.ExternalEgressVectors {
		inf, err := config.ParseInferenceEgress(ev.InferenceEgress)
		if err != nil {
			t.Fatalf("egress[%d] ParseInferenceEgress: %v", i, err)
		}
		ch, err := config.ParseChannelEgress(ev.ChannelEgress)
		if err != nil {
			t.Fatalf("egress[%d] ParseChannelEgress: %v", i, err)
		}
		got := config.CanDispatchExternalCloud(inf, ch, ev.ConnectorEnabled, ev.AllConsented)
		if got != ev.ExternalCloudAllowed {
			t.Fatalf("Lean/Go external egress mismatch on (%s, %s, en=%v, cons=%v): Go=%v != Lean=%v",
				ev.InferenceEgress, ev.ChannelEgress, ev.ConnectorEnabled, ev.AllConsented, got, ev.ExternalCloudAllowed)
		}
	}

	// 3. (#23 PoC regression) Unknown / wrong-case taint strings MUST reject on Parse AND fail-closed to external penalty (7500 bps, NEVER 4500)!
	for _, rawTaint := range []string{"EXTERNAL", "", "web", " none"} {
		if _, err := principal.ParseTaintClass(rawTaint); err == nil {
			t.Fatalf("expected ParseTaintClass(%q) to fail closed", rawTaint)
		}
		tc := principal.TaintClass(rawTaint)
		if tc.Rank() != 2 {
			t.Fatalf("expected unknown taint %q Rank()==2, got %d", rawTaint, tc.Rank())
		}
		gotRisk := principal.ComputeRiskBps(principal.ScopeToolCall, principal.EffectWriteExternal, tc, false, false)
		if gotRisk != 7500 {
			t.Fatalf("SECURITY BREACH (#23): unvalidated taint %q underestimated risk=%d (want 7500)!", rawTaint, gotRisk)
		}
	}
	for _, badInf := range []string{"", "CLOUD_ALLOWED", "internet"} {
		if _, err := config.ParseInferenceEgress(badInf); err == nil {
			t.Fatalf("expected ParseInferenceEgress(%q) to fail closed", badInf)
		}
	}
	for _, badCh := range []string{"", "STANDARD", "strict_allowlist"} {
		if _, err := config.ParseChannelEgress(badCh); err == nil {
			t.Fatalf("expected ParseChannelEgress(%q) to fail closed", badCh)
		}
	}
}

func TestZeroApprovalFatigueAndMonotonicTaint(t *testing.T) {
	if got := principal.EscalateTaint(principal.TaintExternal, principal.TaintRepoPinned); got != principal.TaintExternal {
		t.Fatalf("taint downgraded to %s", got)
	}
	if got := principal.EscalateTaint(principal.TaintNone, principal.TaintRepoPinned); got != principal.TaintRepoPinned {
		t.Fatalf("expected repo_pinned, got %s", got)
	}
	for _, tc := range []principal.TaintClass{principal.TaintNone, principal.TaintRepoPinned, principal.TaintExternal} {
		score := principal.ComputeRiskBps(principal.ScopeToolCall, principal.EffectWriteLocal, tc, true, false)
		if score != 1500 {
			t.Fatalf("expected 1500 bps for isolated worktree write_local under taint=%s, got %d", tc, score)
		}
	}
	// Non-isolated write_local under external taint crosses boundary -> 4500 bps!
	if score := principal.ComputeRiskBps(principal.ScopeToolCall, principal.EffectWriteLocal, principal.TaintExternal, false, false); score != 4500 {
		t.Fatalf("expected 4500 bps for non-isolated write_local under external taint, got %d", score)
	}
}

func TestForbiddenSecretPaths(t *testing.T) {
	blocked := []string{".env", ".env.local", ".envrc", ".env-prod", "foo.env", "config/.env.prod", "secrets/api.txt", "../outside.go", "/etc/passwd", "certs/dev.pem", ".leanrein/state.db", ".git/config"}
	for _, p := range blocked {
		if !principal.IsForbiddenSecretPath(p) {
			t.Fatalf("expected %q to be blocked", p)
		}
	}
	allowed := []string{"README.md", "internal/config/config.go", "spec/LeanRein.lean"}
	for _, p := range allowed {
		if principal.IsForbiddenSecretPath(p) {
			t.Fatalf("expected %q to be allowed", p)
		}
	}
}
