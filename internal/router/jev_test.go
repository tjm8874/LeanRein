package router

import (
	"context"
	"math"
	"testing"

	"github.com/tjm8874/LeanRein/internal/capability"
	"github.com/tjm8874/LeanRein/internal/config"
)

func TestJevSovereignAndQuotaEvacuationAndCalibration(t *testing.T) {
	r := &JevRouter{MinDecisionConfBps: 7500}
	ctx := context.Background()

	// 1. loopback_only forces LOCAL at 10000 bps without network calls
	d1, err := r.Decide(ctx, "Review everything externally", config.InferenceLoopbackOnly, 0)
	if err != nil || d1.Target != TargetLocalWorker || d1.ConfidenceBps != 10000 {
		t.Fatalf("expected sovereign LOCAL override, got %+v, err=%v", d1, err)
	}

	// 2. 95% quota window triggers immediate evacuation to LOCAL
	d2, err := r.Decide(ctx, "Complex task", config.InferenceCloudAllowed, 9500)
	if err != nil || d2.Target != TargetLocalWorker || d2.Reason != "quota_evacuation_95pct" {
		t.Fatalf("expected 95%% quota evacuation, got %+v", d2)
	}

	// 3. Verify BPE prefix mass aggregation ('LOCAL' 62% + 'LOC' 18% vs 'C' 20% -> LOCAL 8000 bps!)
	lps := []capability.TokenLogprob{{
		Token:   "LOCAL",
		Logprob: math.Log(0.62),
		TopLogprobs: []capability.CandidateLogprob{
			{Token: "LOCAL", Logprob: math.Log(0.62)},
			{Token: "C", Logprob: math.Log(0.20)},
			{Token: "LOC", Logprob: math.Log(0.18)},
		},
	}}
	tgt, bps := calibrateBinaryLogprobs("LOCAL", lps)
	if tgt != TargetLocalWorker || bps != 8000 {
		t.Fatalf("expected LOCAL 8000 bps, got %s %d", tgt, bps)
	}
}
