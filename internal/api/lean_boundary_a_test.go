package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tjm8874/LeanRein/internal/config"
	"github.com/tjm8874/LeanRein/internal/mcp"
	"github.com/tjm8874/LeanRein/internal/run"
	"github.com/tjm8874/LeanRein/internal/store"
)

type apiTestRig struct {
	t          *testing.T
	wsDir      string
	st         *store.Store
	cfg        *config.Config
	srv        *Server
	adminToken string
	ts         *httptest.Server
	client     *http.Client
}

func newAPITestRig(t *testing.T) *apiTestRig {
	t.Helper()
	ctx := context.Background()
	wsDir := t.TempDir()

	// Initialize an isolated git repo so worktree step_snapshots & /rewind work over HTTP
	for _, cmdArgs := range [][]string{
		{"init"},
		{"config", "user.email", "test@leanrein.local"},
		{"config", "user.name", "LeanRein Test"},
	} {
		c := exec.Command("git", cmdArgs...)
		c.Dir = wsDir
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", cmdArgs, err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(wsDir, "app.txt"), []byte("line1\nline2\nline3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, cmdArgs := range [][]string{{"add", "app.txt"}, {"commit", "-m", "seed"}} {
		c := exec.Command("git", cmdArgs...)
		c.Dir = wsDir
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", cmdArgs, err, out)
		}
	}

	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.BootstrapProject(ctx, store.BootstrapParams{
		ProjectID:            "default",
		RootPath:             wsDir,
		InferenceEgress:      "cloud_allowed",
		ChannelEgress:        "standard",
		ProjectDailyMicroUSD: 5_000_000,
	}); err != nil {
		t.Fatal(err)
	}

	broker := &mcp.Broker{
		ProjectID:     "default",
		WorkspaceRoot: wsDir,
		Cfg:           cfg,
		Store:         st,
		Peers:         run.DefaultPeerRegistry(),
	}
	srv := &Server{
		ProjectID:     "default",
		WorkspaceRoot: wsDir,
		Cfg:           cfg,
		Store:         st,
		Broker:        broker,
		StartedAt:     time.Now(),
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		ts.Close()
		_ = st.Close()
	})
	return &apiTestRig{
		t:          t,
		wsDir:      wsDir,
		st:         st,
		cfg:        cfg,
		srv:        srv,
		adminToken: srv.EnsureAuth().AdminToken(),
		ts:         ts,
		client:     &http.Client{Transport: &http.Transport{Proxy: nil}},
	}
}

func (r *apiTestRig) callJSON(method, path string, body any, headers map[string]string) (int, map[string]any, http.Header) {
	r.t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			r.t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, r.ts.URL+path, reader)
	if err != nil {
		r.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+r.adminToken)
	for k, v := range headers {
		if k == "Host" {
			req.Host = v
		} else if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	resp, err := r.client.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	rawResp, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	_ = json.Unmarshal(rawResp, &out)
	return resp.StatusCode, out, resp.Header
}

// Covers Theorems 1–3:
// - LeanRein.ConfigSchema.ceiling_monotone
// - LeanRein.ConfigSchema.ceiling_idempotent
// - LeanRein.ConfigSchema.canonical_leaf_count
func TestAPIBoundary_ConfigSchemaTheorems(t *testing.T) {
	rig := newAPITestRig(t)

	// CSRF & Fetch Metadata boundary checks + security headers
	code, _, hdr := rig.callJSON(http.MethodGet, "/api/v1/config", nil, nil)
	if code != http.StatusOK {
		t.Fatalf("GET /config status=%d", code)
	}
	if hdr.Get("X-Content-Type-Options") != "nosniff" || hdr.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing security headers: %+v", hdr)
	}
	// LeanRein.ConfigSchema.canonical_leaf_count == 22
	_, cfgMap, _ := rig.callJSON(http.MethodGet, "/api/v1/config", nil, nil)
	if int(cfgMap["leaf_count"].(float64)) != 22 {
		t.Fatalf("canonical_leaf_count mismatch: got %v, want 22", cfgMap["leaf_count"])
	}

	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/config/effective", map[string]any{}, map[string]string{"Origin": "https://evil.example"}); c != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin POST, got %d", c)
	}
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/config/effective", map[string]any{}, map[string]string{"Sec-Fetch-Site": "cross-site"}); c != http.StatusForbidden {
		t.Fatalf("expected 403 on Sec-Fetch-Site: cross-site POST, got %d", c)
	}

	// Exhaustive 3x3 lattice + budget (ceiling-1, ceiling, ceiling+1) for ceiling_monotone & ceiling_idempotent
	infLevels := []config.InferenceEgress{config.InferenceLoopbackOnly, config.InferenceTrustedLANOnly, config.InferenceCloudAllowed}
	chLevels := []config.ChannelEgress{config.ChannelNone, config.ChannelAllowlisted, config.ChannelStandard}
	for _, ci := range infLevels {
		for _, ri := range infLevels {
			for _, cc := range chLevels {
				for _, rc := range chLevels {
					for _, reqBud := range []int64{999, 1000, 1001} {
						ceil := config.EffectiveSecurity{InferenceEgress: ci, ChannelEgress: cc, DailyBudgetMicroUSD: 1000}
						req := config.EffectiveSecurity{InferenceEgress: ri, ChannelEgress: rc, DailyBudgetMicroUSD: reqBud}
						c1, r1, _ := rig.callJSON(http.MethodPost, "/api/v1/config/effective", map[string]any{"ceiling": ceil, "requested": req}, nil)
						if c1 != http.StatusOK {
							t.Fatalf("effective config failed: %d", c1)
						}
						effRaw, _ := json.Marshal(r1["effective"])
						var eff1 config.EffectiveSecurity
						_ = json.Unmarshal(effRaw, &eff1)
						if eff1.InferenceEgress.Rank() > ceil.InferenceEgress.Rank() ||
							eff1.ChannelEgress.Rank() > ceil.ChannelEgress.Rank() ||
							eff1.DailyBudgetMicroUSD > ceil.DailyBudgetMicroUSD {
							t.Fatalf("ceiling_monotone violated: eff=%+v > ceil=%+v", eff1, ceil)
						}
						// Re-apply projection (LeanRein.ConfigSchema.ceiling_idempotent)
						_, r2, _ := rig.callJSON(http.MethodPost, "/api/v1/config/effective", map[string]any{"ceiling": ceil, "requested": eff1}, nil)
						eff2Raw, _ := json.Marshal(r2["effective"])
						if string(effRaw) != string(eff2Raw) {
							t.Fatalf("ceiling_idempotent violated: %s != %s", effRaw, eff2Raw)
						}
					}
				}
			}
		}
	}
}

// Covers Theorems 4–6:
// - LeanRein.AgentLoop.terminates
// - LeanRein.AgentLoop.stall_halts_after_warning
// - LeanRein.AgentLoop.hop_limit_safe_checkpoint
func TestAPIBoundary_AgentLoopTheorems(t *testing.T) {
	rig := newAPITestRig(t)

	// 1. LeanRein.AgentLoop.terminates (maxTurns = 2 boundary: turn 0->1, 1->2, at 2 -> max_turns, at 3 -> idempotent max_turns)
	code, _, _ := rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/runs", map[string]any{"run_id": "run-term", "prompt": "hi"}, nil)
	if code != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted, got %d", code)
	}
	lcfg := map[string]any{"MaxTurns": 2, "MaxToolCalls": 10, "ConsecutiveLimit": 3, "WindowRepeatLimit": 5, "StallWindowSteps": 8}
	obsProgress := map[string]any{"BudgetOK": true, "MadeProgress": true, "NewToolCalls": 1}

	for step := 1; step <= 2; step++ {
		_, res, _ := rig.callJSON(http.MethodPost, "/api/v1/runs/run-term/step", map[string]any{"config": lcfg, "obs": obsProgress}, nil)
		st := res["state"].(map[string]any)
		if st["Stop"].(string) != "running" {
			t.Fatalf("step %d expected running, got %v", step, st["Stop"])
		}
	}
	// Boundary turnsUsed == maxTurns (2) -> MUST halt with max_turns (!= running)
	_, resHalt, _ := rig.callJSON(http.MethodPost, "/api/v1/runs/run-term/step", map[string]any{"config": lcfg, "obs": obsProgress}, nil)
	if resHalt["state"].(map[string]any)["Stop"].(string) != "max_turns" {
		t.Fatalf("terminates violated at turnsUsed==maxTurns: got %+v", resHalt)
	}

	// 2. LeanRein.AgentLoop.stall_halts_after_warning (exact 8-step stall boundary: steps 1..7 unwarned, step 8 warns, step 9 halts loop_detected)
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/runs", map[string]any{"run_id": "run-stall", "prompt": "stall"}, nil)
	obsStall := map[string]any{"BudgetOK": true, "MadeProgress": false, "NewToolCalls": 1}
	for step := 1; step <= 7; step++ {
		_, res, _ := rig.callJSON(http.MethodPost, "/api/v1/runs/run-stall/step", map[string]any{"obs": obsStall}, nil)
		st := res["state"].(map[string]any)
		if st["WarnedOnce"].(bool) || st["Stop"].(string) != "running" {
			t.Fatalf("step %d (<8) should not warn/halt yet: %+v", step, st)
		}
	}
	_, res8, _ := rig.callJSON(http.MethodPost, "/api/v1/runs/run-stall/step", map[string]any{"obs": obsStall}, nil)
	st8 := res8["state"].(map[string]any)
	if !st8["WarnedOnce"].(bool) || st8["Stop"].(string) != "running" {
		t.Fatalf("step 8 (==stallWindowSteps) must set WarnedOnce=true while running: %+v", st8)
	}
	_, res9, _ := rig.callJSON(http.MethodPost, "/api/v1/runs/run-stall/step", map[string]any{"obs": obsStall}, nil)
	if res9["state"].(map[string]any)["Stop"].(string) != "loop_detected" {
		t.Fatalf("step 9 after warning must halt with loop_detected: %+v", res9)
	}

	// 3. LeanRein.AgentLoop.hop_limit_safe_checkpoint (max_collab_hops=2, budget=1000)
	// (#155) Same-stage scouting -> scouting continuation must succeed and increment hop & reserved.
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/chains", map[string]any{"chain_id": "ch-hop", "max_collab_hops": 2, "chain_budget_micro_usd": 1000}, nil)
	c1, h1, _ := rig.callJSON(http.MethodPost, "/api/v1/chains/ch-hop/advance", map[string]any{"next_stage": "scouting", "reserve_micro_usd": 400}, nil)
	c2, h2, _ := rig.callJSON(http.MethodPost, "/api/v1/chains/ch-hop/advance", map[string]any{"next_stage": "parallel_review", "reserve_micro_usd": 600}, nil)
	if c1 != http.StatusOK || c2 != http.StatusOK || int(h1["hop_count"].(float64)) != 1 || int(h2["hop_count"].(float64)) != 2 || int(h2["reserved_micro_usd"].(float64)) != 1000 {
		t.Fatalf("expected exact boundary hop=2 reserved=1000 (including scouting->scouting), got c1=%d h1=%+v c2=%d h2=%+v", c1, h1, c2, h2)
	}
	// Hop 3 (hopCount == maxHops) -> transitions to waiting_human_checkpoint without exceeding maxHops
	_, h3, _ := rig.callJSON(http.MethodPost, "/api/v1/chains/ch-hop/advance", map[string]any{"next_stage": "synthesizing", "reserve_micro_usd": 0}, nil)
	if h3["stage"].(string) != "waiting_human_checkpoint" || int(h3["hop_count"].(float64)) != 2 {
		t.Fatalf("hop_limit_safe_checkpoint violated at maxHops: %+v", h3)
	}
	// Budget +1 overrun (1001 > 1000) -> waiting_human_checkpoint with reserved=0
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/chains", map[string]any{"chain_id": "ch-bud", "max_collab_hops": 3, "chain_budget_micro_usd": 1000}, nil)
	_, hb, _ := rig.callJSON(http.MethodPost, "/api/v1/chains/ch-bud/advance", map[string]any{"next_stage": "drafting", "reserve_micro_usd": 1001}, nil)
	if hb["stage"].(string) != "waiting_human_checkpoint" || int(hb["reserved_micro_usd"].(float64)) != 0 {
		t.Fatalf("hop_limit_safe_checkpoint violated on budget+1: %+v", hb)
	}
}

// Covers Theorems 7–12:
// - LeanRein.CapabilityRouter.transport_zone_sound
// - LeanRein.CapabilityRouter.egress_no_leak
// - LeanRein.BudgetLedger.no_overspend
// - LeanRein.BudgetLedger.parallel_unsettled_blocks_overrun
// - LeanRein.BudgetLedger.quota_evacuates_before_exhaustion
// - LeanRein.SessionRun.fork_point_in_time_isolated
func TestAPIBoundary_RouterBudgetAndForkTheorems(t *testing.T) {
	rig := newAPITestRig(t)

	// Theorem 7: LeanRein.CapabilityRouter.transport_zone_sound
	for _, bad := range []map[string]any{
		{"connector_id": "bad-1", "vendor": "x", "transport": "vendor_api", "auth_kind": "api_key", "credential_ref": "k", "model_family": "gpt", "trust_zone": "loopback"},
		{"connector_id": "bad-2", "vendor": "x", "transport": "a2a", "auth_kind": "api_key", "credential_ref": "k", "model_family": "gpt", "trust_zone": "trusted_lan"},
		{"connector_id": "bad-3", "vendor": "x", "transport": "official_harness_acp", "auth_kind": "ambient_cli_login", "credential_ref": "none", "model_family": "claude", "trust_zone": "external_cloud"}, // missing human owner_principal_id
	} {
		if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/peer-connectors", bad, nil); c != http.StatusConflict {
			t.Fatalf("expected 409 for invalid transport×zone %v, got %d", bad["connector_id"], c)
		}
	}
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/peer-connectors", map[string]any{
		"connector_id": "ext-valid", "peer_principal_id": "agent:ext-valid", "vendor": "v",
		"transport": "vendor_api", "auth_kind": "api_key", "credential_ref": "k",
		"model_family": "mistral", "trust_zone": "external_cloud",
	}, nil); c != http.StatusCreated {
		t.Fatalf("valid external_cloud peer_connector failed: %d", c)
	}
	// External cloud peer MUST be blocked from workspace_worktree editor_mode!
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/members", map[string]any{
		"principal_id": "agent:ext-valid", "collab_role": "lead_editor", "editor_mode": "workspace_worktree", "consent_external_ai": 1,
	}, nil); c != http.StatusConflict {
		t.Fatalf("expected 409 on external_cloud workspace_worktree, got %d", c)
	}

	// Theorem 8: LeanRein.CapabilityRouter.egress_no_leak
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/outbox/peer-dispatch", map[string]any{
		"effect_id": "eg-ok", "connector_id": "openrouter-grok", "target_peer": "agent:or-grok",
	}, nil); c != http.StatusCreated {
		t.Fatalf("expected 201 when cloud_allowed+standard+consented, got %d", c)
	}
	// Downgrade channel_connector_egress -> none: external cloud dispatch MUST fail (409), loopback STILL succeeds (201)!
	_, _, _ = rig.callJSON(http.MethodPut, "/api/v1/projects/default/egress", map[string]any{"channel_connector_egress": "none"}, nil)
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/outbox/peer-dispatch", map[string]any{
		"effect_id": "eg-chan-none", "connector_id": "openrouter-grok", "target_peer": "agent:or-grok",
	}, nil); c != http.StatusConflict {
		t.Fatalf("egress_no_leak violated when channel=none: %d", c)
	}
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/outbox/peer-dispatch", map[string]any{
		"effect_id": "eg-loop-ok", "connector_id": "local-qwen4", "target_peer": "agent:local-qwen4",
	}, nil); c != http.StatusCreated {
		t.Fatalf("loopback dispatch should succeed under channel=none, got %d", c)
	}
	// Restore channel=standard, test consent=0 block
	_, _, _ = rig.callJSON(http.MethodPut, "/api/v1/projects/default/egress", map[string]any{"channel_connector_egress": "standard"}, nil)
	_, _, _ = rig.callJSON(http.MethodPatch, "/api/v1/sessions/sess-default/members/human:owner/consent", map[string]any{"consent_external_ai": 0}, nil)
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/outbox/peer-dispatch", map[string]any{
		"effect_id": "eg-no-consent", "connector_id": "openrouter-grok", "target_peer": "agent:or-grok",
	}, nil); c != http.StatusConflict {
		t.Fatalf("egress_no_leak violated when consent=0: %d", c)
	}
	_, _, _ = rig.callJSON(http.MethodPatch, "/api/v1/sessions/sess-default/members/human:owner/consent", map[string]any{"consent_external_ai": 1}, nil)

	// Theorems 9 & 10: LeanRein.BudgetLedger.no_overspend & parallel_unsettled_blocks_overrun
	caps100 := map[string]any{"OwnerDailyMicroUSD": 100, "ProjectDailyMicroUSD": 100, "StepMaxMicroUSD": 100}
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/budget/reserve", map[string]any{
		"ReservationID": "r-60a", "ReserveMicroUSD": 60, "Caps": caps100,
	}, nil); c != http.StatusOK {
		t.Fatalf("reserve 60/100 failed: %d", c)
	}
	// Exact Lean counterexample: cap=100, reserved=60, parallel unsettled req=60 -> MUST block (402)!
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/budget/reserve", map[string]any{
		"ReservationID": "r-60b", "ReserveMicroUSD": 60, "Caps": caps100,
	}, nil); c != http.StatusPaymentRequired {
		t.Fatalf("parallel_unsettled_blocks_overrun violated: expected 402, got %d", c)
	}
	// Exact boundary: req=40 (60+40 == 100) -> 200 OK; req=1 (100+1 > 100) -> 402!
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/budget/reserve", map[string]any{
		"ReservationID": "r-40", "ReserveMicroUSD": 40, "Caps": caps100,
	}, nil); c != http.StatusOK {
		t.Fatalf("exact boundary 100/100 failed: %d", c)
	}
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/budget/reserve", map[string]any{
		"ReservationID": "r-plus1", "ReserveMicroUSD": 1, "Caps": caps100,
	}, nil); c != http.StatusPaymentRequired {
		t.Fatalf("cap+1 boundary failed: expected 402, got %d", c)
	}
	// Settle r-60a at actual=20 -> spent=20, reserved=40 -> remaining=40!
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/budget/settle", map[string]any{
		"reservation_id": "r-60a", "actual_micro_usd": 20,
	}, nil); c != http.StatusOK {
		t.Fatalf("settle failed: %d", c)
	}
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/budget/reserve", map[string]any{
		"ReservationID": "r-post-settle", "ReserveMicroUSD": 40, "Caps": caps100,
	}, nil); c != http.StatusOK {
		t.Fatalf("post-settlement exact boundary failed: %d", c)
	}

	// Theorem 11: LeanRein.BudgetLedger.quota_evacuates_before_exhaustion (7999 / 8000 / 9499 / 9500 / 10000 / 10001)
	for _, tc := range []struct {
		bps  int
		want string
	}{
		{7999, "proceed"},
		{8000, "block_new_factory_batch"},
		{9499, "block_new_factory_batch"},
		{9500, "checkpoint_and_evacuate"},
		{10000, "checkpoint_and_evacuate"},
	} {
		c, res, _ := rig.callJSON(http.MethodPost, "/api/v1/quota-windows", map[string]any{
			"connector_id": "openrouter-grok", "window_kind": "rolling_5h", "used_bps": tc.bps,
		}, nil)
		if c != http.StatusOK || res["action"].(string) != tc.want {
			t.Fatalf("quota boundary %d bps: got status=%d action=%v, want %s", tc.bps, c, res["action"], tc.want)
		}
	}
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/quota-windows", map[string]any{
		"connector_id": "openrouter-grok", "window_kind": "rolling_5h", "used_bps": 10001,
	}, nil); c != http.StatusConflict {
		t.Fatalf("expected 409 for used_bps=10001, got %d", c)
	}

	// Theorem 12: LeanRein.SessionRun.fork_point_in_time_isolated + §6.2 Watermark SSE
	_, ev1, _ := rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/events", map[string]any{"text": "ev1"}, nil)
	_, ev2, _ := rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/events", map[string]any{"text": "ev2-fork-point"}, nil)
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/events", map[string]any{"text": "ev3-after-fork"}, nil)
	id1 := int64(ev1["event_id"].(float64))
	id2 := int64(ev2["event_id"].(float64))

	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/fork", map[string]any{
		"child_session_id": "sess-child", "forked_at_event_id": id2,
	}, nil); c != http.StatusCreated {
		t.Fatalf("fork failed: %d", c)
	}
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/events", map[string]any{"text": "ev4-parent-later"}, nil)

	_, childEvs, _ := rig.callJSON(http.MethodGet, "/api/v1/sessions/sess-child/events", nil, nil)
	list := childEvs["events"].([]any)
	if len(list) != 2 {
		t.Fatalf("fork_point_in_time_isolated violated: child saw %d events, want 2", len(list))
	}
	// Verify SSE replay_sync watermark after K=id1
	sseReq, _ := http.NewRequest(http.MethodGet, rig.ts.URL+"/api/v1/sessions/sess-child/stream?after_event_id="+strings.TrimSpace(jsonNumber(id1)), nil)
	sseReq.Header.Set("Authorization", "Bearer "+rig.adminToken)
	sseResp, err := rig.client.Do(sseReq)
	if err != nil {
		t.Fatal(err)
	}
	sseBytes, _ := io.ReadAll(sseResp.Body)
	sseResp.Body.Close()
	if !strings.Contains(string(sseBytes), "event: replay_sync") || strings.Contains(string(sseBytes), "ev3-after-fork") {
		t.Fatalf("unexpected SSE watermark replay output: %s", string(sseBytes))
	}
}

func jsonNumber(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}
