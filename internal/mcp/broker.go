// Package mcp implements LeanRein's Governed Bidirectional Multi-LLM MCP Broker
// built on the official `github.com/modelcontextprotocol/go-sdk/mcp` SDK.
// Supports both `leanrein mcp-serve --project <id>` (Stdio) and `/api/v1/mcp`
// (Streamable HTTP), enforcing SQLite 2-axis Egress triggers, workspace secret-path
// exclusion, 6-tier budget reservations, and Toolset B idempotency (§12.7).
package mcp

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tjm8874/LeanRein/internal/capability"
	"github.com/tjm8874/LeanRein/internal/config"
	"github.com/tjm8874/LeanRein/internal/router"
	"github.com/tjm8874/LeanRein/internal/run"
	"github.com/tjm8874/LeanRein/internal/store"
)

type Broker struct {
	ProjectID     string
	WorkspaceRoot string
	Cfg           *config.Config
	Store         *store.Store
	Client        *capability.Client
	Peers         run.PeerRegistry
}

type ConsultPeerArgs struct {
	Peer         string   `json:"peer" jsonschema:"Target peer family: auto (Jev routed), local-qwen4, grok, gpt, claude, or gemini"`
	RunID        string   `json:"run_id,omitempty" jsonschema:"Optional active run_id to taint as external upon peer advice ingestion"`
	Model        string   `json:"model,omitempty" jsonschema:"Optional explicit model slug override"`
	Prompt       string   `json:"prompt" jsonschema:"Prompt or question to dispatch"`
	ContextFiles []string `json:"context_files,omitempty" jsonschema:"Optional workspace-relative regular file paths (no symlinks, secrets/.env automatically excluded, 128 KiB cap)"`
	MaxTokens    int      `json:"max_tokens,omitempty" jsonschema:"Maximum output tokens (default 512)"`
}

type CrossFamilyReviewArgs struct {
	ArtifactText        string   `json:"artifact_text" jsonschema:"Code diff, specification, or plan text to review blindly across model families"`
	Reviewers           []string `json:"reviewers,omitempty" jsonschema:"Reviewer peer keys (default: ['grok','gpt'])"`
	MinDistinctFamilies int      `json:"min_distinct_families,omitempty" jsonschema:"Minimum distinct model families including lead (default 2)"`
}

type EmptyArgs struct{}

type StartScheduledTaskArgs struct {
	AutomationID string         `json:"automation_id" jsonschema:"Scheduled automation identifier"`
	FireSlotKey  string         `json:"fire_slot_key" jsonschema:"Deterministic schedule slot key (e.g. RFC3339 timestamp)"`
	Params       map[string]any `json:"params,omitempty" jsonschema:"Untrusted inbound schedule parameters"`
}

type RunIDArgs struct {
	RunID       string `json:"run_id" jsonschema:"Target LeanRein run_id"`
	PrincipalID string `json:"principal_id,omitempty" jsonschema:"Caller principal_id for active-role verification (default human:owner)"`
}

// NewServer constructs an official MCP SDK Server populated with Toolset A and Toolset B.
func (b *Broker) NewServer() *sdkmcp.Server {
	srv := sdkmcp.NewServer(&sdkmcp.Implementation{
		Name:    "leanrein",
		Version: "1.15.0",
	}, nil)

	objOut := map[string]any{"type": "object"}

	// Toolset A-1: consult_peer
	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:         "consult_peer",
		Description:  "Consult another LLM family (auto, local-qwen4, grok, gpt, claude, gemini) under LeanRein SQLite 2-axis Egress triggers, secret-path exclusion, and 6-tier budget controls.",
		OutputSchema: objOut,
	}, b.handleConsultPeer)

	// Toolset A-2: run_cross_family_review
	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:         "run_cross_family_review",
		Description:  "Execute an immutable Cross-Family Blind Review round across >=2 distinct model families in SQLite collab_rounds and evaluate quorum.",
		OutputSchema: objOut,
	}, b.handleCrossFamilyReview)

	// Toolset A-3: list_models_and_quota
	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:         "list_models_and_quota",
		Description:  "List configured local and cloud LLM peers, live reachability, project 2-axis egress posture, and 6-tier daily budget usage.",
		OutputSchema: objOut,
	}, b.handleListModelsAndQuota)

	// Toolset B-1: start_scheduled_task
	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:         "start_scheduled_task",
		Description:  "Inbound scheduler trigger with (automation_id, fire_slot_key, params_sha256) idempotency and 409 Conflict guard.",
		OutputSchema: objOut,
	}, b.handleStartScheduledTask)

	// Toolset B-2: get_run_status
	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:         "get_run_status",
		Description:  "Query status and taint_class of a LeanRein run_id.",
		OutputSchema: objOut,
	}, b.handleGetRunStatus)

	// Toolset B-3: collect_run_result
	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:         "collect_run_result",
		Description:  "Collect final status and summary of a scheduled run after re-verifying active non-revoked project membership.",
		OutputSchema: objOut,
	}, b.handleCollectRunResult)

	return srv
}

func (b *Broker) ServeStdio(ctx context.Context) error {
	return b.NewServer().Run(ctx, &sdkmcp.StdioTransport{})
}

func (b *Broker) StreamableHTTPHandler() http.Handler {
	srv := b.NewServer()
	return sdkmcp.NewStreamableHTTPHandler(func(_ *http.Request) *sdkmcp.Server {
		return srv
	}, nil)
}

func (b *Broker) handleConsultPeer(ctx context.Context, _ *sdkmcp.CallToolRequest, in ConsultPeerArgs) (*sdkmcp.CallToolResult, any, error) {
	if in.Peer == "" || in.Prompt == "" {
		return nil, nil, errors.New("consult_peer requires non-empty 'peer' and 'prompt'")
	}
	peerKey := in.Peer
	var routeInfo *router.RouteDecision
	if peerKey == "auto" {
		var infEg string
		_ = b.Store.DB().QueryRowContext(ctx, "SELECT inference_egress FROM projects WHERE id = ?", b.ProjectID).Scan(&infEg)
		jev := &router.JevRouter{
			Client: b.Client,
			DecisionEndpoint: capability.Endpoint{
				ID:            "local-decision",
				Dialect:       capability.DialectOpenAICompat,
				BaseURL:       "http://127.0.0.1:8081/v1",
				CredentialRef: "none",
				DefaultModel:  "decision-qwen3.5-4b-q8",
				ModelFamily:   "qwen",
				TrustZone:     "loopback",
			},
			MinDecisionConfBps: int(b.Cfg.Routing.MinDecisionConfBps.Setting),
		}
		dec, err := jev.Decide(ctx, in.Prompt, config.InferenceEgress(infEg), 0)
		if err != nil {
			return errorResult(err.Error()), nil, nil
		}
		routeInfo = &dec
		if dec.Target == router.TargetCloudPeer {
			peerKey = "grok"
		} else {
			peerKey = "local-qwen4"
		}
	}

	// (#95) Always bind an external peer consultation to a persisted run_id so external taint is recorded.
	runID := strings.TrimSpace(in.RunID)
	if runID == "" {
		if pt, ok := b.Peers[peerKey]; ok && pt.Endpoint.TrustZone != "loopback" {
			return errorResult("consult_peer to external peer requires explicit run_id so external taint is persisted (#95)"), nil, nil
		}
	}

	res, err := run.ConsultPeer(ctx, b.Store, b.Client, b.Peers, run.ConsultRequest{
		ProjectID:     b.ProjectID,
		RunID:         runID,
		WorkspaceRoot: b.WorkspaceRoot,
		PeerKey:       peerKey,
		ModelOverride: in.Model,
		Prompt:        in.Prompt,
		ContextFiles:  in.ContextFiles,
		MaxTokens:     in.MaxTokens,
		DailyCapMicro: b.Cfg.Security.DailyCloudBudgetMicroUSD.Setting,
	})
	if err != nil {
		return errorResult(err.Error()), nil, nil
	}
	if routeInfo != nil {
		return jsonResult(map[string]any{"jev_route": routeInfo, "result": res}), nil, nil
	}
	return jsonResult(res), nil, nil
}

func (b *Broker) handleCrossFamilyReview(ctx context.Context, _ *sdkmcp.CallToolRequest, in CrossFamilyReviewArgs) (*sdkmcp.CallToolResult, any, error) {
	if in.ArtifactText == "" {
		return nil, nil, errors.New("run_cross_family_review requires non-empty 'artifact_text'")
	}
	revs := in.Reviewers
	if len(revs) == 0 {
		revs = []string{"grok", "gpt"}
	}
	res, err := run.RunCrossFamilyReview(ctx, b.Store, b.Client, b.Peers, run.BlindReviewRequest{
		ProjectID:           b.ProjectID,
		ArtifactText:        in.ArtifactText,
		ReviewerPeers:       revs,
		MinDistinctFamilies: in.MinDistinctFamilies,
		DailyCapMicro:       b.Cfg.Security.DailyCloudBudgetMicroUSD.Setting,
	})
	if err != nil {
		return errorResult(err.Error()), nil, nil
	}
	return jsonResult(res), nil, nil
}

func (b *Broker) handleListModelsAndQuota(ctx context.Context, _ *sdkmcp.CallToolRequest, _ EmptyArgs) (*sdkmcp.CallToolResult, any, error) {
	usage, _ := b.Store.GetUsageReport(ctx, b.ProjectID)
	var infEg, chEg string
	_ = b.Store.DB().QueryRowContext(ctx,
		"SELECT inference_egress, channel_connector_egress FROM projects WHERE id = ?", b.ProjectID,
	).Scan(&infEg, &chEg)

	decUp := b.Client != nil && b.Client.ProbeReachable("http://127.0.0.1:8081/v1")
	_, errOR := capability.ResolveSecret("keychain:leanrein/openrouter_api_key")

	var peers []map[string]any
	for _, k := range []string{"local-qwen4", "grok", "gpt", "claude", "gemini"} {
		pt, ok := b.Peers[k]
		if !ok {
			continue
		}
		reachable := errOR == nil
		if pt.Endpoint.TrustZone == "loopback" && b.Client != nil {
			reachable = b.Client.ProbeReachable(pt.Endpoint.BaseURL)
		}
		peers = append(peers, map[string]any{
			"peer":          k,
			"default_model": pt.Endpoint.DefaultModel,
			"model_family":  pt.Endpoint.ModelFamily,
			"trust_zone":    pt.Endpoint.TrustZone,
			"reachable":     reachable,
		})
	}
	return jsonResult(map[string]any{
		"project_id":                b.ProjectID,
		"inference_egress":          infEg,
		"channel_connector_egress":  chEg,
		"local_jev_8081_reachable":  decUp,
		"openrouter_key_configured": errOR == nil,
		"daily_budget_micro_usd":    b.Cfg.Security.DailyCloudBudgetMicroUSD.Setting,
		"usage":                     usage,
		"peers":                     peers,
	}), nil, nil
}

func (b *Broker) handleStartScheduledTask(ctx context.Context, _ *sdkmcp.CallToolRequest, in StartScheduledTaskArgs) (*sdkmcp.CallToolResult, any, error) {
	if in.AutomationID == "" || in.FireSlotKey == "" {
		return nil, nil, errors.New("automation_id and fire_slot_key required")
	}
	canonicalParams, _ := json.Marshal(in.Params)
	sum := sha256.Sum256(canonicalParams)
	pSHA := hex.EncodeToString(sum[:])

	runID, conflict, err := b.startScheduledIdempotent(ctx, in.AutomationID, in.FireSlotKey, pSHA)
	if conflict {
		return nil, nil, errors.New("409 Conflict: fire_slot_key already executed with different params_sha256")
	}
	if err != nil {
		return nil, nil, err
	}
	return jsonResult(map[string]any{
		"run_id":        runID,
		"taint_class":   "external",
		"trust":         "untrusted",
		"params_sha256": pSHA,
	}), nil, nil
}

func (b *Broker) handleGetRunStatus(ctx context.Context, _ *sdkmcp.CallToolRequest, in RunIDArgs) (*sdkmcp.CallToolResult, any, error) {
	if in.RunID == "" {
		return nil, nil, errors.New("run_id required")
	}
	var status, taint string
	err := b.Store.DB().QueryRowContext(ctx,
		"SELECT status, taint_class FROM runs WHERE run_id = ?", in.RunID,
	).Scan(&status, &taint)
	if err != nil {
		return errorResult("run not found: " + in.RunID), nil, nil
	}
	return jsonResult(map[string]any{"run_id": in.RunID, "status": status, "taint_class": taint}), nil, nil
}

func (b *Broker) handleCollectRunResult(ctx context.Context, _ *sdkmcp.CallToolRequest, in RunIDArgs) (*sdkmcp.CallToolResult, any, error) {
	if in.RunID == "" {
		return nil, nil, errors.New("run_id required")
	}
	caller := in.PrincipalID
	if caller == "" {
		caller = "human:owner"
	}
	// Active non-revoked project role recheck (§12.7 Toolset B)
	var activeCount int
	if err := b.Store.DB().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM project_members
		  WHERE project_id = ? AND principal_id = ? AND role IN ('owner','admin','member','reviewer','viewer')`,
		b.ProjectID, caller,
	).Scan(&activeCount); err != nil || activeCount == 0 {
		return errorResult("403 Forbidden: principal lacks active non-revoked project membership"), nil, nil
	}

	var status, taint string
	var stopReason sql.NullString
	err := b.Store.DB().QueryRowContext(ctx,
		"SELECT status, taint_class, stop_reason FROM runs WHERE run_id = ? AND billing_project_id = ?",
		in.RunID, b.ProjectID,
	).Scan(&status, &taint, &stopReason)
	if err != nil {
		return errorResult("run not found in project: " + in.RunID), nil, nil
	}
	return jsonResult(map[string]any{
		"run_id":      in.RunID,
		"project_id":  b.ProjectID,
		"status":      status,
		"taint_class": taint,
		"stop_reason": stopReason.String,
		"trust":       "untrusted",
	}), nil, nil
}

func (b *Broker) startScheduledIdempotent(ctx context.Context, autoID, slotKey, paramsSHA string) (string, bool, error) {
	var existingSHA, existingRun string
	err := b.Store.DB().QueryRowContext(ctx,
		"SELECT params_sha256, run_id_audit FROM automation_fires WHERE automation_id = ? AND fire_slot_key = ?",
		autoID, slotKey,
	).Scan(&existingSHA, &existingRun)
	if err == nil {
		if existingSHA != paramsSHA {
			return "", true, nil
		}
		return existingRun, false, nil
	}

	now := time.Now().Unix()
	runID := fmt.Sprintf("run-sched-%d", time.Now().UnixNano())
	sessID := "sess-" + b.ProjectID
	txErr := b.Store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		if _, e := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO automations(automation_id, project_id, trigger_kind, prompt_template, enabled)
			 VALUES (?, ?, 'inbound_mcp_schedule', 'inbound scheduled work', 1)`,
			autoID, b.ProjectID,
		); e != nil {
			return e
		}
		if _, e := tx.ExecContext(ctx,
			`INSERT INTO runs(run_id, session_id, requester_principal_id, billing_project_id, automation_id, idempotency_key, request_sha256, profile_id, profile_version, tainted, taint_class, status, started_at)
			 VALUES (?, ?, 'system:core', ?, ?, ?, ?, 'default', 1, 1, 'external', 'queued', ?)`,
			runID, sessID, b.ProjectID, autoID, autoID+":"+slotKey, paramsSHA, now,
		); e != nil {
			return e
		}
		_, e := tx.ExecContext(ctx,
			`INSERT INTO automation_fires(automation_id, fire_slot_key, params_sha256, run_id, run_id_audit, fired_at)
			 VALUES (?, ?, ?, ?, ?, ?)`,
			autoID, slotKey, paramsSHA, runID, runID, now,
		)
		return e
	})
	return runID, false, txErr
}

func jsonResult(v any) *sdkmcp.CallToolResult {
	raw, _ := json.MarshalIndent(v, "", "  ")
	return &sdkmcp.CallToolResult{
		Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: string(raw)}},
	}
}

func errorResult(msg string) *sdkmcp.CallToolResult {
	return &sdkmcp.CallToolResult{
		Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: msg}},
		IsError: true,
	}
}
