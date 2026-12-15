package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/tjm8874/LeanRein/internal/policy"
	"github.com/tjm8874/LeanRein/internal/store"
)

func (s *Server) registerCollabAndReleaseRoutes(mux *http.ServeMux) {
	s.registerEgressAndOutboxRoutes(mux)

	mux.HandleFunc("POST /api/v1/chains", s.handleCreateChain)
	mux.HandleFunc("POST /api/v1/chains/{chain_id}/advance", s.handleAdvanceChainHop)
	mux.HandleFunc("POST /api/v1/collab/rounds", s.handleCreateCollabRound)
	mux.HandleFunc("PATCH /api/v1/collab/rounds/{chain_id}/{round_no}", s.handleMutateCollabRound)
	mux.HandleFunc("POST /api/v1/collab/verdicts", s.handleSubmitVerdict)
	mux.HandleFunc("GET /api/v1/collab/rounds/{chain_id}/{round_no}/quorum", s.handleEvaluateQuorum)

	mux.HandleFunc("POST /api/v1/releases", s.handleCreateRelease)
	mux.HandleFunc("POST /api/v1/releases/{release_id}/receipts", s.handleAddReleaseReceipt)
	mux.HandleFunc("PATCH /api/v1/releases/{release_id}/receipts", s.handleMutateReleaseReceipt)
	mux.HandleFunc("POST /api/v1/releases/{release_id}/publish", s.handlePublishRelease)
	mux.HandleFunc("POST /api/v1/releases/{release_id}/rechecks", s.handleRecordReleaseRecheck)
	mux.HandleFunc("GET /api/v1/releases/{release_id}", s.handleGetRelease)
}

func (s *Server) handleCreateChain(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ChainID        string `json:"chain_id"`
		SessionID      string `json:"session_id"`
		LeadID         string `json:"lead_editor_principal_id"`
		LeadFamily     string `json:"lead_model_family"`
		MaxHops        int    `json:"max_collab_hops"`
		BudgetMicroUSD int64  `json:"chain_budget_micro_usd"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.ChainID == "" {
		body.ChainID = fmt.Sprintf("chain-%d", time.Now().UnixNano())
	}
	if body.SessionID == "" {
		body.SessionID = "sess-" + s.ProjectID
	}
	if body.LeadID == "" {
		body.LeadID = "agent:local-qwen4"
	}
	if body.LeadFamily == "" {
		body.LeadFamily = "qwen"
	}
	if body.MaxHops <= 0 {
		body.MaxHops = 3
	}
	if body.BudgetMicroUSD <= 0 {
		body.BudgetMicroUSD = 1_000_000
	}
	now := time.Now().Unix()
	if err := s.Store.WithWriteTx(r.Context(), func(tx *sql.Tx) error {
		if err := store.CheckInitialChainEditor(r.Context(), tx, body.SessionID, body.LeadID, body.LeadFamily); err != nil {
			return err
		}
		_, e := tx.ExecContext(r.Context(),
			`INSERT INTO collab_chains(chain_id, session_id, project_id, stage, lead_editor_principal_id, lead_model_family, editor_epoch, current_round_no, target_ref, hop_count, max_collab_hops, chain_budget_micro_usd, reserved_micro_usd, spent_micro_usd, created_at, updated_at)
			 VALUES (?, ?, ?, 'scouting', ?, ?, 1, 1, 'HEAD', 0, ?, ?, 0, 0, ?, ?)`,
			body.ChainID, body.SessionID, s.ProjectID, body.LeadID, body.LeadFamily, body.MaxHops, body.BudgetMicroUSD, now, now,
		)
		return e
	}); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"chain_id": body.ChainID})
}

// handleAdvanceChainHop mirrors LeanRein.AgentLoop.advanceCollabHop (`hop_limit_safe_checkpoint`).
func (s *Server) handleAdvanceChainHop(w http.ResponseWriter, r *http.Request) {
	chainID := r.PathValue("chain_id")
	var body struct {
		NextStage       string `json:"next_stage"`
		ReserveMicroUSD int64  `json:"reserve_micro_usd"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.ReserveMicroUSD < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "negative reservation"})
		return
	}
	var stage string
	var hops, maxHops int
	var spent, reserved, budget int64
	err := s.Store.WithWriteTx(r.Context(), func(tx *sql.Tx) error {
		if e := tx.QueryRowContext(r.Context(),
			"SELECT stage, hop_count, max_collab_hops, spent_micro_usd, reserved_micro_usd, chain_budget_micro_usd FROM collab_chains WHERE chain_id = ?",
			chainID,
		).Scan(&stage, &hops, &maxHops, &spent, &reserved, &budget); e != nil {
			return e
		}
		curStage := stage
		if hops >= maxHops || spent > budget || reserved > budget-spent || body.ReserveMicroUSD > budget-spent-reserved {
			stage = "waiting_human_checkpoint"
		} else {
			stage = body.NextStage
			hops++
			reserved += body.ReserveMicroUSD
		}
		if policy.IsTerminalCollabChainStage(curStage) || !policy.CanTransitionCollabChainStage(curStage, stage) {
			return fmt.Errorf("collab_chains.stage illegal FSM transition %s -> %s", curStage, stage)
		}
		_, e := tx.ExecContext(r.Context(),
			"UPDATE collab_chains SET stage = ?, hop_count = ?, reserved_micro_usd = ?, updated_at = ? WHERE chain_id = ?",
			stage, hops, reserved, time.Now().Unix(), chainID,
		)
		return e
	})
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"chain_id":           chainID,
		"stage":              stage,
		"hop_count":          hops,
		"max_collab_hops":    maxHops,
		"spent_micro_usd":    spent,
		"reserved_micro_usd": reserved,
		"budget_micro_usd":   budget,
	})
}

func (s *Server) handleCreateCollabRound(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ChainID             string   `json:"chain_id"`
		RoundNo             int      `json:"round_no"`
		TargetSHA256        string   `json:"target_sha256"`
		LeadPrincipalID     string   `json:"lead_principal_id"`
		LeadModelFamily     string   `json:"lead_model_family"`
		RequiredReviewers   []string `json:"required_reviewers"`
		MinDistinctFamilies int      `json:"min_distinct_families"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	reqJSON, _ := json.Marshal(body.RequiredReviewers)
	err := s.Store.WithWriteTx(r.Context(), func(tx *sql.Tx) error {
		// LeanRein.SSOTIr.round_insert_iff binds the caller's claims to the stored editor and effective family.
		if err := store.CheckCollabRound(r.Context(), tx, body.ChainID, body.LeadPrincipalID, body.LeadModelFamily); err != nil {
			return err
		}
		_, e := tx.ExecContext(r.Context(),
			`INSERT INTO collab_rounds(chain_id, round_no, target_sha256, lead_principal_id, lead_model_family, required_reviewers_json, min_distinct_families, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			body.ChainID, body.RoundNo, body.TargetSHA256, body.LeadPrincipalID, body.LeadModelFamily, string(reqJSON), body.MinDistinctFamilies, time.Now().Unix(),
		)
		return e
	})
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"chain_id": body.ChainID, "round_no": body.RoundNo})
}

func (s *Server) handleMutateCollabRound(w http.ResponseWriter, r *http.Request) {
	chainID := r.PathValue("chain_id")
	roundNo, _ := strconv.Atoi(r.PathValue("round_no"))
	err := s.Store.WithWriteTx(r.Context(), func(tx *sql.Tx) error {
		_, e := tx.ExecContext(r.Context(),
			"UPDATE collab_rounds SET min_distinct_families = 1 WHERE chain_id = ? AND round_no = ?", chainID, roundNo)
		return e
	})
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"updated": true})
}

func (s *Server) handleSubmitVerdict(w http.ResponseWriter, r *http.Request) {
	var body struct {
		VerdictID   string `json:"verdict_id"`
		ChainID     string `json:"chain_id"`
		RoundNo     int    `json:"round_no"`
		TargetSHA   string `json:"reviewed_target_sha256"`
		ReviewerID  string `json:"reviewer_principal_id"`
		ModelFamily string `json:"model_family"`
		Verdict     string `json:"verdict"`
		P0          int    `json:"p0_finding_count"`
		P1          int    `json:"p1_finding_count"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.VerdictID == "" {
		body.VerdictID = fmt.Sprintf("vrd-%d", time.Now().UnixNano())
	}
	err := s.Store.WithWriteTx(r.Context(), func(tx *sql.Tx) error {
		if err := store.CheckReviewVerdict(r.Context(), tx, body.ChainID, body.RoundNo, body.TargetSHA, body.ReviewerID, body.ModelFamily, body.Verdict, body.P0, body.P1); err != nil {
			return err
		}
		_, e := tx.ExecContext(r.Context(),
			`INSERT INTO review_verdicts(verdict_id, chain_id, round_no, reviewed_target_sha256, reviewer_principal_id, model_family, saw_other_verdicts, verdict, p0_finding_count, p1_finding_count, artifact_id_ref, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, NULL, ?)`,
			body.VerdictID, body.ChainID, body.RoundNo, body.TargetSHA, body.ReviewerID, body.ModelFamily, body.Verdict, body.P0, body.P1, time.Now().Unix(),
		)
		return e
	})
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"verdict_id": body.VerdictID})
}

func (s *Server) handleEvaluateQuorum(w http.ResponseWriter, r *http.Request) {
	chainID := r.PathValue("chain_id")
	roundNo, _ := strconv.Atoi(r.PathValue("round_no"))
	var leadFam, reqJSON, targetSHA string
	var minFam int
	if err := s.Store.DB().QueryRowContext(r.Context(),
		"SELECT lead_model_family, required_reviewers_json, min_distinct_families, target_sha256 FROM collab_rounds WHERE chain_id = ? AND round_no = ?",
		chainID, roundNo,
	).Scan(&leadFam, &reqJSON, &minFam, &targetSHA); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "round not found"})
		return
	}
	var reqRevs []string
	_ = json.Unmarshal([]byte(reqJSON), &reqRevs)
	responded := map[string]bool{}
	families := map[string]bool{leadFam: true}
	reqChanges, openP0P1, approves := 0, 0, 0

	rows, _ := s.Store.DB().QueryContext(r.Context(),
		"SELECT reviewer_principal_id, model_family, verdict, p0_finding_count, p1_finding_count FROM review_verdicts WHERE chain_id = ? AND round_no = ? AND reviewed_target_sha256 = ?",
		chainID, roundNo, targetSHA)
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var rev, fam, v string
			var p0, p1 int
			if rows.Scan(&rev, &fam, &v, &p0, &p1) == nil {
				if v != "abstain" {
					responded[rev] = true
				}
				if v == "request_changes" {
					reqChanges++
				}
				openP0P1 += p0 + p1
				if v == "approve" {
					approves++
					families[fam] = true
				}
			}
		}
	}
	allResp := true
	for _, rr := range reqRevs {
		if !responded[rr] {
			allResp = false
		}
	}
	quorum := allResp && reqChanges == 0 && openP0P1 == 0 && approves >= 2 && len(families) >= minFam
	writeJSON(w, http.StatusOK, map[string]any{
		"chain_id":                chainID,
		"round_no":                roundNo,
		"all_required_responded":  allResp,
		"request_changes_count":   reqChanges,
		"open_p0_p1_count":        openP0P1,
		"approve_count":           approves,
		"distinct_families_count": len(families),
		"min_distinct_families":   minFam,
		"quorum_met":              quorum,
	})
}

func (s *Server) handleCreateRelease(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ReleaseID      string `json:"release_id"`
		SemverTag      string `json:"semver_tag"`
		MergeCommitSHA string `json:"merge_commit_sha"`
		TagCommitSHA   string `json:"tag_target_commit_sha"`
		ApprovalID     string `json:"approval_id"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	err := s.Store.WithWriteTx(r.Context(), func(tx *sql.Tx) error {
		_, e := tx.ExecContext(r.Context(),
			`INSERT INTO release_ledgers(release_id, project_id, semver_tag, issue_ref, task_spec_sha256, gates_manifest_version, gate_receipts_json, pr_verified_commit_sha, merge_commit_sha, tag_target_commit_sha, tree_sha256, factory_tool_versions_json, assets_sha256_json, approval_id, release_stage, post_release_smoke_status)
			 VALUES (?, ?, ?, '#1', 'sha256:spec', '0.9.5', '{"gates":"all_green"}', ?, ?, ?, 'sha256:tree', '{"go":"1.27"}', '{}', ?, 'smoke_verifying', 'pending')`,
			body.ReleaseID, s.ProjectID, body.SemverTag, body.MergeCommitSHA, body.MergeCommitSHA, body.TagCommitSHA, body.ApprovalID,
		)
		return e
	})
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"release_id": body.ReleaseID})
}

func (s *Server) handleAddReleaseReceipt(w http.ResponseWriter, r *http.Request) {
	relID := r.PathValue("release_id")
	var body struct {
		TargetPlatform string `json:"target_platform"`
		AssetSHA256    string `json:"asset_sha256"`
		ByteSize       int64  `json:"byte_size"`
		UploadStatus   string `json:"upload_status"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	err := s.Store.WithWriteTx(r.Context(), func(tx *sql.Tx) error {
		if err := store.CheckReceiptWrite(r.Context(), tx, relID); err != nil {
			return err
		}
		_, e := tx.ExecContext(r.Context(),
			`INSERT INTO release_asset_receipts(release_id, target_platform, asset_sha256, byte_size, upload_status, verified_at)
			 VALUES (?, ?, ?, ?, ?, ?)`,
			relID, body.TargetPlatform, body.AssetSHA256, body.ByteSize, body.UploadStatus, time.Now().Unix(),
		)
		return e
	})
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"release_id": relID, "target_platform": body.TargetPlatform})
}

func (s *Server) handleMutateReleaseReceipt(w http.ResponseWriter, r *http.Request) {
	relID := r.PathValue("release_id")
	err := s.Store.WithWriteTx(r.Context(), func(tx *sql.Tx) error {
		if err := store.CheckReceiptWrite(r.Context(), tx, relID); err != nil {
			return err
		}
		_, e := tx.ExecContext(r.Context(),
			"UPDATE release_asset_receipts SET asset_sha256 = 'tampered' WHERE release_id = ?", relID)
		return e
	})
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"updated": true})
}

func (s *Server) handlePublishRelease(w http.ResponseWriter, r *http.Request) {
	relID := r.PathValue("release_id")
	now := time.Now().Unix()
	err := s.Store.WithWriteTx(r.Context(), func(tx *sql.Tx) error {
		var curStage string
		if e := tx.QueryRowContext(r.Context(), "SELECT release_stage FROM release_ledgers WHERE release_id = ?", relID).Scan(&curStage); e != nil {
			return e
		}
		if policy.IsTerminalReleaseStage(curStage) || !policy.CanTransitionReleaseStage(curStage, "published") {
			return fmt.Errorf("release_ledgers.release_stage illegal FSM transition %s -> published", curStage)
		}
		_, e := tx.ExecContext(r.Context(),
			"UPDATE release_ledgers SET release_stage = 'published', post_release_smoke_status = 'passed', post_release_smoke_at = ?, published_at = ? WHERE release_id = ?",
			now, now, relID,
		)
		return e
	})
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"release_id": relID, "release_stage": "published"})
}

func (s *Server) handleRecordReleaseRecheck(w http.ResponseWriter, r *http.Request) {
	relID := r.PathValue("release_id")
	var body struct {
		RecheckID      string `json:"recheck_id"`
		TargetPlatform string `json:"target_platform"`
		ObservedSHA    string `json:"observed_sha256"`
		CheckStatus    string `json:"check_status"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.RecheckID == "" {
		body.RecheckID = fmt.Sprintf("rchk-%d", time.Now().UnixNano())
	}
	var stage, smoke string
	err := s.Store.WithWriteTx(r.Context(), func(tx *sql.Tx) error {
		var e error
		stage, smoke, e = store.RecordReleaseRecheck(r.Context(), tx, body.RecheckID, relID,
			body.TargetPlatform, body.ObservedSHA, body.CheckStatus, time.Now().Unix())
		return e
	})
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"release_id": relID, "release_stage": stage, "post_release_smoke_status": smoke})
}

func (s *Server) handleGetRelease(w http.ResponseWriter, r *http.Request) {
	relID := r.PathValue("release_id")
	var stage, smoke, tag string
	if err := s.Store.DB().QueryRowContext(r.Context(),
		"SELECT semver_tag, release_stage, post_release_smoke_status FROM release_ledgers WHERE release_id = ?", relID,
	).Scan(&tag, &stage, &smoke); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "release not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"release_id": relID, "semver_tag": tag, "release_stage": stage, "post_release_smoke_status": smoke})
}
