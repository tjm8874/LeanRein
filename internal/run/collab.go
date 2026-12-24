package run

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/tjm8874/LeanRein/internal/capability"
	"github.com/tjm8874/LeanRein/internal/store"
	"github.com/tjm8874/LeanRein/internal/tools"
)

type PeerRegistry map[string]PeerTarget

type PeerTarget struct {
	PeerPrincipalID string
	ConnectorID     string
	Endpoint        capability.Endpoint
	ReserveMicroUSD int64
}

func DefaultPeerRegistry() PeerRegistry {
	return PeerRegistry{
		"local-qwen4": {
			PeerPrincipalID: "agent:local-qwen4",
			ConnectorID:     "local-qwen4",
			Endpoint: capability.Endpoint{
				ID:            "local-qwen4",
				Dialect:       capability.DialectOpenAICompat,
				BaseURL:       "http://127.0.0.1:8082/v1",
				CredentialRef: "none",
				DefaultModel:  "Qwen4-35B-A3B-oQ4e-mtp",
				ModelFamily:   "qwen",
				TrustZone:     "loopback",
			},
			ReserveMicroUSD: 0,
		},
		"grok": {
			PeerPrincipalID: "agent:or-grok",
			ConnectorID:     "openrouter-grok",
			Endpoint: capability.Endpoint{
				ID:            "openrouter-grok",
				Dialect:       capability.DialectOpenAICompat,
				BaseURL:       "https://openrouter.ai/api/v1",
				CredentialRef: "keychain:leanrein/openrouter_api_key",
				DefaultModel:  "x-ai/grok-4.7",
				ModelFamily:   "grok",
				TrustZone:     "external_cloud",
			},
			ReserveMicroUSD: 50_000, // $0.05 conservative pre-reservation
		},
		"gpt": {
			PeerPrincipalID: "agent:or-gpt",
			ConnectorID:     "openrouter-gpt",
			Endpoint: capability.Endpoint{
				ID:            "openrouter-gpt",
				Dialect:       capability.DialectOpenAICompat,
				BaseURL:       "https://openrouter.ai/api/v1",
				CredentialRef: "keychain:leanrein/openrouter_api_key",
				DefaultModel:  "openai/gpt-5.6-luna",
				ModelFamily:   "gpt",
				TrustZone:     "external_cloud",
			},
			ReserveMicroUSD: 50_000,
		},
		"claude": {
			PeerPrincipalID: "agent:or-claude",
			ConnectorID:     "openrouter-claude",
			Endpoint: capability.Endpoint{
				ID:            "openrouter-claude",
				Dialect:       capability.DialectOpenAICompat,
				BaseURL:       "https://openrouter.ai/api/v1",
				CredentialRef: "keychain:leanrein/openrouter_api_key",
				DefaultModel:  "anthropic/claude-haiku-5.5",
				ModelFamily:   "claude",
				TrustZone:     "external_cloud",
			},
			ReserveMicroUSD: 50_000,
		},
		"gemini": {
			PeerPrincipalID: "agent:or-gemini",
			ConnectorID:     "openrouter-gemini",
			Endpoint: capability.Endpoint{
				ID:            "openrouter-gemini",
				Dialect:       capability.DialectOpenAICompat,
				BaseURL:       "https://openrouter.ai/api/v1",
				CredentialRef: "keychain:leanrein/openrouter_api_key",
				DefaultModel:  "google/gemini-4-hydrogen",
				ModelFamily:   "gemini",
				TrustZone:     "external_cloud",
			},
			ReserveMicroUSD: 50_000,
		},
	}
}

type ConsultRequest struct {
	ProjectID     string
	RunID         string
	WorkspaceRoot string
	PeerKey       string
	ModelOverride string
	Prompt        string
	ContextFiles  []string
	MaxTokens     int
	DailyCapMicro int64
}

type ConsultResult struct {
	PeerKey      string `json:"peer"`
	Model        string `json:"model"`
	ModelFamily  string `json:"model_family"`
	Trust        string `json:"trust"` // always "untrusted" (§12.7)
	PacketSHA256 string `json:"packet_sha256"`
	Content      string `json:"content"`
	InputTokens  int64  `json:"input_tokens"`
	OutputTokens int64  `json:"output_tokens"`
	CostMicroUSD int64  `json:"cost_micro_usd"`
	LatencyMS    int64  `json:"latency_ms"`
}

// ConsultPeer routes an IDE or CLI peer consultation through SQLite 2-axis Egress
// triggers, workspace secret-path exclusion, and 6-tier budget reservation.
func ConsultPeer(ctx context.Context, st *store.Store, client *capability.Client, reg PeerRegistry, req ConsultRequest) (ConsultResult, error) {
	target, ok := reg[req.PeerKey]
	if !ok {
		return ConsultResult{}, fmt.Errorf("unknown peer %q", req.PeerKey)
	}
	var fullPrompt strings.Builder
	fullPrompt.WriteString(req.Prompt)

	for _, rel := range req.ContextFiles {
		if req.WorkspaceRoot == "" {
			return ConsultResult{}, fmt.Errorf("workspace root not configured for context_files")
		}
		raw, err := tools.ReadFileConfined(req.WorkspaceRoot, rel, 128<<10)
		if err != nil {
			return ConsultResult{}, fmt.Errorf("context file %q rejected: %w", rel, err)
		}
		fullPrompt.WriteString("\n\n--- FILE: " + rel + " ---\n")
		fullPrompt.Write(raw)
	}

	model := target.Endpoint.DefaultModel
	if req.ModelOverride != "" {
		model = req.ModelOverride
	}
	nowNano := time.Now().UnixNano()
	effID := fmt.Sprintf("eff-%s-%d", req.PeerKey, nowNano)
	resID := fmt.Sprintf("res-%s-%d", req.PeerKey, nowNano)
	sessID := "sess-" + req.ProjectID

	packetMap := map[string]any{
		"project_id": req.ProjectID,
		"peer":       req.PeerKey,
		"model":      model,
		"prompt":     fullPrompt.String(),
	}
	packetBytes, _ := json.Marshal(packetMap)

	// (#110) When run_id is supplied, verify it exists in this project before dispatch
	if req.RunID != "" {
		var runExists int
		if err := st.DB().QueryRowContext(ctx,
			"SELECT COUNT(*) FROM runs WHERE run_id = ? AND billing_project_id = ?", req.RunID, req.ProjectID,
		).Scan(&runExists); err != nil || runExists != 1 {
			return ConsultResult{}, fmt.Errorf("unknown or cross-project run_id %q for project %q (#110)", req.RunID, req.ProjectID)
		}
	}

	// 1-2. Single atomic SQLite Tx: Outbox 2-axis Egress/consent/taint + 6-tier budget reservation
	// + `dispatched_unknown` & `res:<id>` binding (#100, #122, #129, #131).
	// Eliminates any committed `(prepared, reserved)` crash window.
	dailyCap := req.DailyCapMicro
	if dailyCap <= 0 {
		dailyCap = 5_000_000
	}
	packetSHA, err := st.PrepareReserveAndDispatchPeerAtomic(ctx,
		store.PeerDispatchSpec{
			EffectID:       effID,
			ProjectID:      req.ProjectID,
			RunID:          req.RunID,
			SessionID:      sessID,
			ConnectorID:    target.ConnectorID,
			TargetPeerID:   target.PeerPrincipalID,
			IdempotencyKey: effID,
			PayloadJSON:    string(packetBytes),
		},
		store.ReserveRequest{
			ReservationID:   resID,
			ProjectID:       req.ProjectID,
			RunID:           req.RunID,
			PrincipalID:     "human:owner",
			EndpointID:      target.Endpoint.ID,
			Model:           model,
			ReserveMicroUSD: target.ReserveMicroUSD,
			Caps: store.SixTierCaps{
				OwnerDailyMicroUSD:   dailyCap,
				ProjectDailyMicroUSD: dailyCap,
				StepMaxMicroUSD:      1_000_000,
			},
		},
	)
	if err != nil {
		return ConsultResult{}, err
	}

	// 3. Execute wire call
	maxTok := req.MaxTokens
	if maxTok <= 0 {
		maxTok = 512
	}
	zero := 0.0
	resp, callErr := client.Chat(ctx, target.Endpoint, capability.ChatRequest{
		RequireComplete: true,
		Model:           model,
		Messages:        []capability.Message{{Role: "user", Content: fullPrompt.String()}},
		MaxTokens:       maxTok,
		Temperature:     &zero,
		DisableThinking: true,
	})
	if callErr != nil {
		outcome := "dispatched_unknown"
		if errors.Is(callErr, capability.ErrPreSend) {
			outcome = "pre_send_failed"
		}
		if finErr := st.FinalizePeerDispatchAtomic(ctx, effID, resID, outcome, "", 0, 0, 0); finErr != nil {
			return ConsultResult{}, fmt.Errorf("%w (finalize error: %v)", callErr, finErr)
		}
		return ConsultResult{}, callErr
	}

	settledCost := resp.CostMicroUSD
	if !resp.CostKnown && target.ReserveMicroUSD > 0 {
		settledCost = -1 // (#37) unknown provider cost settles conservatively at reserved ceiling, never $0
	}
	if finErr := st.FinalizePeerDispatchAtomic(ctx, effID, resID, "confirmed", resp.Model, settledCost, resp.InputTokens, resp.OutputTokens); finErr != nil {
		return ConsultResult{}, fmt.Errorf("atomic settlement/effect commit failed: %w", finErr)
	}
	if req.RunID != "" {
		if tErr := st.WithWriteTx(ctx, func(tx *sql.Tx) error {
			res, e := tx.ExecContext(ctx, "UPDATE runs SET tainted = 1, taint_class = 'external' WHERE run_id = ?", req.RunID)
			if e != nil {
				return e
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return fmt.Errorf("run %q missing during taint escalation (#110)", req.RunID)
			}
			return nil
		}); tErr != nil {
			return ConsultResult{}, fmt.Errorf("failed to escalate run taint after peer consult: %w", tErr)
		}
	}

	return ConsultResult{
		PeerKey:      req.PeerKey,
		Model:        resp.Model,
		ModelFamily:  target.Endpoint.ModelFamily,
		Trust:        "untrusted",
		PacketSHA256: packetSHA,
		Content:      strings.TrimSpace(resp.Content),
		InputTokens:  resp.InputTokens,
		OutputTokens: resp.OutputTokens,
		CostMicroUSD: resp.CostMicroUSD,
		LatencyMS:    resp.LatencyMS,
	}, nil
}

type BlindReviewRequest struct {
	ProjectID           string
	ArtifactText        string
	ReviewerPeers       []string // e.g. ["grok", "gpt"] alongside lead "local-qwen4" (qwen)
	MinDistinctFamilies int
	DailyCapMicro       int64
}

type ReviewerVote struct {
	PeerKey      string `json:"peer"`
	Model        string `json:"model"`
	ModelFamily  string `json:"model_family"`
	Verdict      string `json:"verdict"` // approve | request_changes | abstain
	P0Count      int    `json:"p0_finding_count"`
	P1Count      int    `json:"p1_finding_count"`
	Summary      string `json:"summary"`
	CostMicroUSD int64  `json:"cost_micro_usd"`
	LatencyMS    int64  `json:"latency_ms"`
}

type BlindReviewResult struct {
	ChainID          string         `json:"chain_id"`
	RoundNo          int            `json:"round_no"`
	TargetSHA256     string         `json:"target_sha256"`
	LeadFamily       string         `json:"lead_model_family"`
	DistinctFamilies []string       `json:"distinct_approving_families"`
	QuorumMet        bool           `json:"quorum_met"`
	Votes            []ReviewerVote `json:"votes"`
}

// RunCrossFamilyReview records an immutable `collab_rounds` row in SQLite, dispatches
// blind parallel reviews across distinct model families, enforces `verdict_guard_ins`,
// and evaluates cross-family quorum (LeanRein.ApprovalAcl.cross_family_quorum_sound).
func RunCrossFamilyReview(ctx context.Context, st *store.Store, client *capability.Client, reg PeerRegistry, req BlindReviewRequest) (BlindReviewResult, error) {
	if len(req.ReviewerPeers) < 2 {
		return BlindReviewResult{}, fmt.Errorf("cross-family blind review requires at least 2 reviewers")
	}
	minFam := req.MinDistinctFamilies
	if minFam < 2 {
		minFam = 2
	}
	targetSum := sha256.Sum256([]byte(req.ArtifactText))
	targetSHA := hex.EncodeToString(targetSum[:])
	chainID := fmt.Sprintf("chain-%d", time.Now().UnixNano())
	sessID := "sess-" + req.ProjectID
	now := time.Now().Unix()

	var reqPrincipals []string
	for _, pk := range req.ReviewerPeers {
		pt, ok := reg[pk]
		if !ok {
			return BlindReviewResult{}, fmt.Errorf("unknown reviewer peer %q", pk)
		}
		reqPrincipals = append(reqPrincipals, pt.PeerPrincipalID)
	}
	reqJSON, _ := json.Marshal(reqPrincipals)
	// The round leader is the built-in local peer, independent of the reviewer registry.
	lead := DefaultPeerRegistry()["local-qwen4"]
	editor, family := lead.PeerPrincipalID, lead.Endpoint.ModelFamily

	if err := st.WithWriteTx(ctx, func(tx *sql.Tx) error {
		if err := store.CheckInitialChainEditor(ctx, tx, sessID, editor, family); err != nil {
			return fmt.Errorf("create collab_chain: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO collab_chains(
			   chain_id, session_id, project_id, stage, lead_editor_principal_id, lead_model_family,
			   editor_epoch, current_round_no, target_ref, hop_count, max_collab_hops,
			   chain_budget_micro_usd, reserved_micro_usd, spent_micro_usd, stop_reason, created_at, updated_at
			 ) VALUES (?, ?, ?, 'parallel_review', ?, ?, 1, 1, 'HEAD', 1, 3, 1000000, 0, 0, NULL, ?, ?)`,
			chainID, sessID, req.ProjectID, editor, family, now, now,
		); err != nil {
			return fmt.Errorf("create collab_chain: %w", err)
		}
		// LeanRein.SSOTIr.round_insert_iff also applies to a round opened by the review runner.
		if err := store.CheckCollabRound(ctx, tx, chainID, editor, family); err != nil {
			return fmt.Errorf("create immutable collab_round: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO collab_rounds(
			   chain_id, round_no, target_sha256, lead_principal_id, lead_model_family,
			   required_reviewers_json, min_distinct_families, created_at
			 ) VALUES (?, 1, ?, ?, ?, ?, ?, ?)`,
			chainID, targetSHA, editor, family, string(reqJSON), minFam, now,
		); err != nil {
			return fmt.Errorf("create immutable collab_round: %w", err)
		}
		return nil
	}); err != nil {
		return BlindReviewResult{}, err
	}

	reviewPrompt := "You are an independent blind code/spec reviewer in LeanRein Cross-Family Review.\n" +
		"Inspect the artifact below for P0 (security/data-loss) or P1 (correctness/deadlock) defects.\n" +
		"Respond ONLY with compact JSON: {\"verdict\":\"approve\"|\"request_changes\",\"p0\":0,\"p1\":0,\"summary\":\"one concise sentence\"}\n\n" +
		"--- ARTIFACT ---\n" + req.ArtifactText

	votes := make([]ReviewerVote, len(req.ReviewerPeers))
	var wg sync.WaitGroup
	for i, pk := range req.ReviewerPeers {
		wg.Add(1)
		go func(idx int, peerKey string) {
			defer wg.Done()
			pt := reg[peerKey]
			cr, err := ConsultPeer(ctx, st, client, reg, ConsultRequest{
				ProjectID:     req.ProjectID,
				PeerKey:       peerKey,
				Prompt:        reviewPrompt,
				MaxTokens:     800,
				DailyCapMicro: req.DailyCapMicro,
			})
			if err != nil {
				votes[idx] = ReviewerVote{
					PeerKey:     peerKey,
					ModelFamily: pt.Endpoint.ModelFamily,
					Verdict:     "abstain",
					Summary:     "dispatch failed: " + err.Error(),
				}
				return
			}
			v, p0, p1, sum := parseReviewJSON(cr.Content)
			votes[idx] = ReviewerVote{
				PeerKey:      peerKey,
				Model:        cr.Model,
				ModelFamily:  cr.ModelFamily,
				Verdict:      v,
				P0Count:      p0,
				P1Count:      p1,
				Summary:      sum,
				CostMicroUSD: cr.CostMicroUSD,
				LatencyMS:    cr.LatencyMS,
			}
		}(i, pk)
	}
	wg.Wait()

	// Persist verdicts into SQLite `review_verdicts` (enforced by `verdict_guard_ins`!)
	allResponded := true
	reqChanges := 0
	openP0P1 := 0
	approves := 0
	familySet := map[string]bool{family: true} // lead_model_family

	if err := st.WithWriteTx(ctx, func(tx *sql.Tx) error {
		for i, v := range votes {
			reviewer := reg[v.PeerKey].PeerPrincipalID
			if err := store.CheckReviewVerdict(ctx, tx, chainID, 1, targetSHA, reviewer, v.ModelFamily, v.Verdict, v.P0Count, v.P1Count); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `INSERT INTO review_verdicts(verdict_id,chain_id,round_no,reviewed_target_sha256,
          reviewer_principal_id,model_family,saw_other_verdicts,verdict,p0_finding_count,p1_finding_count,created_at)
          VALUES (?,?,1,?,?,?,0,?,?,?,?)`, fmt.Sprintf("vrd-%s-%d", chainID, i), chainID, targetSHA, reviewer,
				v.ModelFamily, v.Verdict, v.P0Count, v.P1Count, time.Now().Unix())
			if err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return BlindReviewResult{}, fmt.Errorf("persist review verdicts: %w", err)
	}
	for _, v := range votes {
		if v.Verdict == "abstain" {
			allResponded = false
		}
		if v.Verdict == "request_changes" {
			reqChanges++
		}
		openP0P1 += v.P0Count + v.P1Count
		if v.Verdict == "approve" && v.P0Count == 0 && v.P1Count == 0 {
			approves++
			familySet[v.ModelFamily] = true
		}
	}

	var fams []string
	for f := range familySet {
		fams = append(fams, f)
	}
	quorum := allResponded && reqChanges == 0 && openP0P1 == 0 && approves >= 2 && len(fams) >= minFam

	return BlindReviewResult{
		ChainID:          chainID,
		RoundNo:          1,
		TargetSHA256:     targetSHA,
		LeadFamily:       family,
		DistinctFamilies: fams,
		QuorumMet:        quorum,
		Votes:            votes,
	}, nil
}

func parseReviewJSON(raw string) (verdict string, p0, p1 int, summary string) {
	s := strings.TrimSpace(raw)
	if start := strings.IndexByte(s, '{'); start >= 0 {
		if end := strings.LastIndexByte(s, '}'); end > start {
			s = s[start : end+1]
		}
	}
	var obj struct {
		Verdict string `json:"verdict"`
		P0      int    `json:"p0"`
		P1      int    `json:"p1"`
		Summary string `json:"summary"`
	}
	if err := json.Unmarshal([]byte(s), &obj); err == nil {
		v := strings.ToLower(strings.TrimSpace(obj.Verdict))
		if v != "approve" && v != "request_changes" {
			v = "request_changes"
		}
		if obj.P0 > 0 || obj.P1 > 0 {
			v = "request_changes"
		}
		return v, obj.P0, obj.P1, obj.Summary
	}
	return "request_changes", 0, 1, truncateOneLine(raw)
}

func truncateOneLine(s string) string {
	s = strings.ReplaceAll(strings.TrimSpace(s), "\n", " ")
	if len(s) > 160 {
		return s[:160] + "..."
	}
	return s
}
