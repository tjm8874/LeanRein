// Package router implements Jev (System-1 calibrated logprob Decider) and
// sovereign 2-axis Egress + 95% plan-quota evacuation routing.
package router

import (
	"context"
	"math"
	"strings"

	"github.com/tjm8874/LeanRein/internal/capability"
	"github.com/tjm8874/LeanRein/internal/config"
	"github.com/tjm8874/LeanRein/internal/policy"
)

type RouteTarget string

const (
	TargetLocalWorker RouteTarget = "LOCAL"
	TargetCloudPeer   RouteTarget = "CLOUD"
)

type RouteDecision struct {
	Target        RouteTarget `json:"target"`
	ConfidenceBps int         `json:"confidence_bps"`
	Reason        string      `json:"reason"`
	LatencyMS     int64       `json:"latency_ms"`
}

type JevRouter struct {
	Client             *capability.Client
	DecisionEndpoint   capability.Endpoint
	MinDecisionConfBps int
}

// Decide evaluates whether a task can be handled by the fast local GPU worker
// or benefits from cloud escalation, subject to Owner/Project Egress & Quota rules.
func (r *JevRouter) Decide(ctx context.Context, prompt string, egress config.InferenceEgress, cloudQuotaUsedBps int) (RouteDecision, error) {
	// Hard sovereign guard: loopback_only or trusted_lan_only never escalates to external cloud.
	if egress != config.InferenceCloudAllowed {
		return RouteDecision{
			Target:        TargetLocalWorker,
			ConfidenceBps: policy.MaxRiskBps,
			Reason:        "sovereign_egress_lock:" + string(egress),
		}, nil
	}
	// Plan quota >= 95% (9500 bps) deterministically evacuates to local worker
	// via machine-verified policy.ShouldEvacuateQuota (LeanRein.BudgetLedger.quota_evacuates_before_exhaustion).
	if policy.ShouldEvacuateQuota(cloudQuotaUsedBps / 100) {
		return RouteDecision{
			Target:        TargetLocalWorker,
			ConfidenceBps: policy.MaxRiskBps,
			Reason:        "quota_evacuation_95pct",
		}, nil
	}

	if r.Client == nil || !r.Client.ProbeReachable(r.DecisionEndpoint.BaseURL) {
		return RouteDecision{
			Target:        TargetLocalWorker,
			ConfidenceBps: policy.MaxRiskBps,
			Reason:        "decision_endpoint_offline_fallback_local",
		}, nil
	}

	zero := 0.0
	seed := int64(42)
	resp, err := r.Client.Chat(ctx, r.DecisionEndpoint, capability.ChatRequest{
		Model: r.DecisionEndpoint.DefaultModel,
		Messages: []capability.Message{
			{
				Role:    "system",
				Content: "You are Jev, a binary routing classifier. Output exactly one word: LOCAL (for coding, formatting, refactoring, unit tests, or private repo edits) or CLOUD (only for cross-vendor blind review or broad external web knowledge).",
			},
			{Role: "user", Content: prompt},
		},
		MaxTokens:       3,
		Temperature:     &zero,
		Seed:            &seed,
		Logprobs:        true,
		TopLogprobs:     5,
		DisableThinking: true,
	})
	if err != nil {
		return RouteDecision{
			Target:        TargetLocalWorker,
			ConfidenceBps: policy.MaxRiskBps,
			Reason:        "decision_call_error_fallback_local",
		}, nil
	}

	target, confBps := calibrateBinaryLogprobs(resp.Content, resp.Logprobs)
	minConf := r.MinDecisionConfBps
	if minConf <= 0 {
		minConf = policy.HighRiskBiometricBps
	}
	if target == TargetLocalWorker && confBps < minConf {
		return RouteDecision{
			Target:        TargetCloudPeer,
			ConfidenceBps: confBps,
			Reason:        "low_local_confidence_escalate",
			LatencyMS:     resp.LatencyMS,
		}, nil
	}
	return RouteDecision{
		Target:        target,
		ConfidenceBps: confBps,
		Reason:        "jev_logprob_classified",
		LatencyMS:     resp.LatencyMS,
	}, nil
}

// calibrateBinaryLogprobs aggregates probability mass across "L"/"LOC"/"LOCAL" vs "C"/"CL"/"CLOUD"
// token prefixes in top_logprobs so BPE prefix splits still produce calibrated basis points.
func calibrateBinaryLogprobs(text string, lps []capability.TokenLogprob) (RouteTarget, int) {
	var pLocal, pCloud float64
	for _, tok := range lps {
		if strings.TrimSpace(tok.Token) == "" {
			continue
		}
		cands := tok.TopLogprobs
		if len(cands) == 0 {
			cands = []capability.CandidateLogprob{{Token: tok.Token, Logprob: tok.Logprob}}
		}
		for _, c := range cands {
			u := strings.ToUpper(strings.TrimSpace(c.Token))
			p := math.Exp(c.Logprob)
			if strings.HasPrefix("LOCAL", u) && len(u) > 0 {
				pLocal += p
			} else if strings.HasPrefix("CLOUD", u) && len(u) > 0 {
				pCloud += p
			}
		}
		break
	}
	sum := pLocal + pCloud
	if sum > 0 {
		if pLocal >= pCloud {
			return TargetLocalWorker, int(math.Round((pLocal / sum) * 10000))
		}
		return TargetCloudPeer, int(math.Round((pCloud / sum) * 10000))
	}
	if strings.Contains(strings.ToUpper(text), "CLOUD") {
		return TargetCloudPeer, 5000
	}
	return TargetLocalWorker, 8000
}
