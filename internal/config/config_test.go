package config

import "testing"

func TestLoadDefaultAndCeilingLaws(t *testing.T) {
	cfg, err := LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault failed: %v", err)
	}
	if cfg.SchemaVersion != "0.9.5" {
		t.Fatalf("expected schema_version 0.9.5, got %q", cfg.SchemaVersion)
	}
	if cfg.Routing.MinDecisionConfBps.Setting != 7500 {
		t.Fatalf("expected min_decision_conf_bps=7500, got %d", cfg.Routing.MinDecisionConfBps.Setting)
	}

	ceiling := EffectiveSecurity{
		InferenceEgress:     InferenceTrustedLANOnly,
		ChannelEgress:       ChannelAllowlisted,
		DailyBudgetMicroUSD: 2_000_000,
	}
	escalationAttempt := EffectiveSecurity{
		InferenceEgress:     InferenceCloudAllowed,
		ChannelEgress:       ChannelStandard,
		DailyBudgetMicroUSD: 9_000_000,
	}
	eff := ResolveEffective(ceiling, escalationAttempt)
	if eff != ceiling {
		t.Fatalf("ceiling_monotone violated: got %+v, want %+v", eff, ceiling)
	}
	if ResolveEffective(ceiling, eff) != eff {
		t.Fatalf("ceiling_idempotent violated")
	}

	stricterReq := EffectiveSecurity{
		InferenceEgress:     InferenceLoopbackOnly,
		ChannelEgress:       ChannelNone,
		DailyBudgetMicroUSD: 500_000,
	}
	effStrict := ResolveEffective(ceiling, stricterReq)
	if effStrict != stricterReq {
		t.Fatalf("expected stricter request %+v, got %+v", stricterReq, effStrict)
	}
}
