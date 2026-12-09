// Package automation implements LeanRein's Zero-Credential Gate-0 Protected SCM Guard,
// PR/Issue flood circuit breakers, serialized merge_queue, and 5-target Tier-1 release
// smoke verification with post-publish Auto-Yank (§8.2, §11.6, §12.5, §12.6).
package automation

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	leanrein "github.com/tjm8874/LeanRein"
	"github.com/tjm8874/LeanRein/internal/store"
)

var (
	ErrProtectedBranch    = errors.New("Gate-0 SCM Proxy: direct push to protected branch refused (use leanrein/* branch)")
	ErrTrustCoreProtected = errors.New("Gate-0 SCM Proxy: diff touches protected trust_core.paths without fresh trust_core_override biometric approval")
	ErrRateLimitExceeded  = errors.New("Gate-0 SCM Proxy: daily or concurrent agent PR/Issue ceiling exceeded")
)

// IsTrustCorePath matches `relPath` against all patterns in `ci/trust_core.paths` (§8.2 Gate 0).
func IsTrustCorePath(relPath string) bool {
	clean := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(relPath)), "./")
	if clean == "" || clean == "." {
		return false
	}
	for _, line := range strings.Split(leanrein.TrustCorePathsRaw, "\n") {
		pat := strings.TrimSpace(line)
		if pat == "" || strings.HasPrefix(pat, "#") {
			continue
		}
		if matchTrustGlob(pat, clean) {
			return true
		}
	}
	return false
}

func matchTrustGlob(pat, path string) bool {
	if pat == path {
		return true
	}
	// Prefix directory wildcard: e.g. `ci/**`, `tests/goldens/**`
	if strings.HasSuffix(pat, "/**") {
		prefix := strings.TrimSuffix(pat, "/**")
		return path == prefix || strings.HasPrefix(path, prefix+"/")
	}
	// Recursive extension wildcard: e.g. `spec/**/*.lean`
	if idx := strings.Index(pat, "/**/"); idx >= 0 {
		prefix := pat[:idx]
		tail := pat[idx+4:] // e.g. `*.lean`
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			ok, _ := filepath.Match(tail, filepath.Base(path))
			return ok
		}
	}
	ok, _ := filepath.Match(pat, path)
	return ok
}

type SCMActionRequest struct {
	ProjectID           string   `json:"project_id"`
	RunID               string   `json:"run_id,omitempty"`
	TargetKind          string   `json:"target_kind"` // "scm_push" | "scm_pr" | "scm_issue"
	BranchRef           string   `json:"branch_ref"`
	TargetRef           string   `json:"target_ref"`
	ChangedFiles        []string `json:"changed_files"`
	TrustCoreApprovalID string   `json:"trust_core_approval_id,omitempty"`
	MaxAutoIssuesPerDay int      `json:"max_auto_issues_per_day,omitempty"`
}

// ValidateAndRecordSCM enforces Gate-0 path protection, `main` direct-push ban, and
// PR/Issue flood caps before recording an approved `external_effects` SCM item (§11.6, §12.5).
func ValidateAndRecordSCM(ctx context.Context, st *store.Store, req SCMActionRequest) (string, error) {
	if req.ProjectID == "" {
		req.ProjectID = "default"
	}
	if req.MaxAutoIssuesPerDay <= 0 {
		req.MaxAutoIssuesPerDay = 3
	}

	// 1. Direct push to main/master prohibited; agent pushes restricted to leanrein/* branches
	if req.TargetKind == "scm_push" || req.TargetKind == "scm_pr" {
		br := strings.TrimPrefix(strings.TrimSpace(req.BranchRef), "refs/heads/")
		if br == "" || br == "main" || br == "master" || br == "HEAD" || !strings.HasPrefix(br, "leanrein/") {
			return "", fmt.Errorf("%w: got %q", ErrProtectedBranch, req.BranchRef)
		}
	}

	// 2. Gate-0 Immutable Trust Core check across all changed files
	var touchedCore []string
	for _, f := range req.ChangedFiles {
		if IsTrustCorePath(f) {
			touchedCore = append(touchedCore, f)
		}
	}
	now := time.Now().Unix()
	if len(touchedCore) > 0 {
		if req.TrustCoreApprovalID == "" {
			return "", fmt.Errorf("%w: touched %v", ErrTrustCoreProtected, touchedCore)
		}
		var okCount int
		err := st.DB().QueryRowContext(ctx,
			`SELECT COUNT(*) FROM approvals
			  WHERE approval_id = ? AND project_id = ?
			    AND action_scope = 'trust_core_override' AND status = 'approved'
			    AND auth_assurance = 'hardware_biometric_visual_diff'
			    AND decided_at >= ?`,
			req.TrustCoreApprovalID, req.ProjectID, now-900,
		).Scan(&okCount)
		if err != nil || okCount == 0 {
			return "", fmt.Errorf("%w: override %q invalid or expired (>15m)", ErrTrustCoreProtected, req.TrustCoreApprovalID)
		}
	}

	// 3. Enforce PR & Issue daily/open caps inside single-writer SQLite Tx
	effID := fmt.Sprintf("scm-%s-%d", req.TargetKind, time.Now().UnixNano())
	payloadBytes, _ := json.Marshal(req)
	sum := sha256.Sum256(payloadBytes)
	reqSHA := hex.EncodeToString(sum[:])
	dayStart := now - (now % 86400)

	err := st.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var maxOpenPRs, maxDailyPRs int
		if err := tx.QueryRowContext(ctx,
			"SELECT max_open_agent_prs, max_agent_prs_per_day FROM projects WHERE id = ?", req.ProjectID,
		).Scan(&maxOpenPRs, &maxDailyPRs); err != nil {
			return err
		}

		switch req.TargetKind {
		case "scm_pr":
			var openCount, dailyCount int
			_ = tx.QueryRowContext(ctx,
				"SELECT COUNT(*) FROM external_effects WHERE project_id = ? AND target_kind = 'scm_pr' AND status IN ('prepared','confirmed')",
				req.ProjectID,
			).Scan(&openCount)
			if openCount >= maxOpenPRs {
				return fmt.Errorf("%w: open agent PRs %d >= limit %d", ErrRateLimitExceeded, openCount, maxOpenPRs)
			}
			_ = tx.QueryRowContext(ctx,
				"SELECT COUNT(*) FROM external_effects WHERE project_id = ? AND target_kind = 'scm_pr' AND updated_at >= ?",
				req.ProjectID, dayStart,
			).Scan(&dailyCount)
			if dailyCount >= maxDailyPRs {
				return fmt.Errorf("%w: daily agent PRs %d >= limit %d", ErrRateLimitExceeded, dailyCount, maxDailyPRs)
			}
		case "scm_issue":
			var dailyIssues int
			_ = tx.QueryRowContext(ctx,
				"SELECT COUNT(*) FROM external_effects WHERE project_id = ? AND target_kind = 'scm_issue' AND updated_at >= ?",
				req.ProjectID, dayStart,
			).Scan(&dailyIssues)
			if dailyIssues >= req.MaxAutoIssuesPerDay {
				return fmt.Errorf("%w: daily auto issues %d >= limit %d", ErrRateLimitExceeded, dailyIssues, req.MaxAutoIssuesPerDay)
			}
		case "scm_push":
			// valid leanrein/* branch push
		default:
			return fmt.Errorf("unsupported SCM target_kind %q", req.TargetKind)
		}

		runAudit := req.RunID
		var nullRun any
		if req.RunID != "" {
			nullRun = req.RunID
		} else {
			runAudit = "scm-proxy"
		}
		ref := req.TargetRef
		if ref == "" {
			ref = req.BranchRef
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO external_effects(
			   effect_id, project_id, run_id, run_id_audit, session_id_audit, connector_id,
			   target_kind, target_ref, effect_idempotency_key, canonical_req_sha256,
			   durable_payload_json, lease_owner, lease_expires_at, external_receipt_id, status, updated_at
			 ) VALUES (?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, NULL, NULL, NULL, 'prepared', ?)`,
			effID, req.ProjectID, nullRun, runAudit, "sess-"+req.ProjectID,
			req.TargetKind, ref, effID, reqSHA, string(payloadBytes), now,
		)
		return err
	})
	return effID, err
}

// EnqueueMerge inserts a PR into the serialized `merge_queue` (partial unique index
// `merge_queue_one_live_entry` rejects duplicate live PR entries).
func EnqueueMerge(ctx context.Context, st *store.Store, projectID, targetRef, prRef, headSHA string) (int, error) {
	if targetRef == "" {
		targetRef = "main"
	}
	var pos int
	err := st.WithWriteTx(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx,
			"SELECT COALESCE(MAX(position), 0) + 1 FROM merge_queue WHERE project_id = ? AND target_ref = ?",
			projectID, targetRef,
		).Scan(&pos); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO merge_queue(project_id, target_ref, position, pr_ref, head_sha, status, enqueued_at)
			 VALUES (?, ?, ?, ?, ?, 'queued', ?)`,
			projectID, targetRef, pos, prRef, headSHA, time.Now().Unix(),
		)
		return err
	})
	return pos, err
}

// CompleteMerge transitions a queued PR to `merged` (SQLite trigger `merge_queue_requires_approval_upd`
// enforces an approved `scm_merge` row matching `pr_ref`!).
func CompleteMerge(ctx context.Context, st *store.Store, projectID, prRef string) error {
	return st.WithWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			"UPDATE merge_queue SET status = 'merged' WHERE project_id = ? AND pr_ref = ? AND status IN ('queued','verifying')",
			projectID, prRef,
		)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return fmt.Errorf("live merge_queue entry for %s not found", prRef)
		}
		return nil
	})
}
