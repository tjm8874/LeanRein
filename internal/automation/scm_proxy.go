package automation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	leanrein "github.com/tjm8874/LeanRein"
	"github.com/tjm8874/LeanRein/internal/policy"
	"github.com/tjm8874/LeanRein/internal/store"
	"github.com/tjm8874/LeanRein/internal/tools"
)

var (
	ErrProtectedBranch    = errors.New("Gate-0 SCM Proxy: push/target to protected branch refused (use refs/heads/leanrein/*)")
	ErrTrustCoreProtected = errors.New("Gate-0 SCM Proxy: diff touches protected trust_core.paths without fresh diff-bound 1-time trust_core_override approval")
	ErrInvalidSCMPath     = errors.New("Gate-0 SCM Proxy: non-canonical or unsafe repository path rejected")
	ErrRateLimitExceeded  = errors.New("Gate-0 SCM Proxy: daily or concurrent agent PR/Issue ceiling exceeded")
)

// NormalizeRepoRelPath enforces canonical POSIX repo-relative syntax (#22-1):
// rejects NUL, backslashes, leading/trailing `/`, empty segments, `.` or `..` segments, and drive letters.
func NormalizeRepoRelPath(raw string) (string, error) {
	if raw == "" || strings.ContainsRune(raw, 0) || strings.ContainsRune(raw, '\\') {
		return "", fmt.Errorf("%w: %q", ErrInvalidSCMPath, raw)
	}
	if strings.HasPrefix(raw, "/") || strings.HasSuffix(raw, "/") {
		return "", fmt.Errorf("%w: leading or trailing slash in %q", ErrInvalidSCMPath, raw)
	}
	if len(raw) >= 2 && raw[1] == ':' {
		return "", fmt.Errorf("%w: volume prefix in %q", ErrInvalidSCMPath, raw)
	}
	segs := strings.Split(raw, "/")
	for _, s := range segs {
		if s == "" || s == "." || s == ".." {
			return "", fmt.Errorf("%w: invalid path segment %q in %q", ErrInvalidSCMPath, s, raw)
		}
	}
	return raw, nil
}

// IsTrustCorePath matches `relPath` case-insensitively against `ci/trust_core.paths` (§8.2 Gate 0, #22).
// Malformed/non-canonical paths (leading `/`, `\`, `..`, NUL) return `true` (fail-closed!).
func IsTrustCorePath(relPath string) bool {
	trimmed := strings.TrimSpace(relPath)
	if trimmed == "" || trimmed == "." {
		return false
	}
	norm, err := NormalizeRepoRelPath(trimmed)
	if err != nil {
		// Also strip tricks like `/ci/...` or `ci\...` to confirm fail-closed protection
		return true
	}
	lowerPath := strings.ToLower(norm)
	for _, line := range strings.Split(leanrein.TrustCorePathsRaw, "\n") {
		pat := strings.ToLower(strings.TrimSpace(line))
		if pat == "" || strings.HasPrefix(pat, "#") {
			continue
		}
		if matchTrustGlob(pat, lowerPath) {
			return true
		}
	}
	return false
}

func matchTrustGlob(pat, path string) bool {
	if pat == path {
		return true
	}
	if strings.HasSuffix(pat, "/**") {
		prefix := strings.TrimSuffix(pat, "/**")
		return path == prefix || strings.HasPrefix(path, prefix+"/")
	}
	if idx := strings.Index(pat, "/**/"); idx >= 0 {
		prefix := pat[:idx]
		tail := pat[idx+4:]
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			ok, _ := filepath.Match(tail, filepath.Base(path))
			return ok
		}
	}
	ok, _ := filepath.Match(pat, path)
	return ok
}

// ComputeSCMOverrideArgsHash computes the canonical `canonical_args_hash` bound to an exact `(baseSHA, headSHA, diffSHA256)` (#9).
func ComputeSCMOverrideArgsHash(baseSHA, headSHA, diffSHA256 string) string {
	return fmt.Sprintf("%s..%s:%s", strings.TrimSpace(baseSHA), strings.TrimSpace(headSHA), strings.TrimSpace(diffSHA256))
}

// MergeApprovalArgsHash computes the canonical `canonical_args_hash` bound to `(targetRef, headSHA)` for `scm_merge` (#10).
func MergeApprovalArgsHash(targetRef, headSHA string) string {
	t := strings.TrimSpace(targetRef)
	if t == "" {
		t = "main"
	}
	return t + "@" + strings.TrimSpace(headSHA)
}

// InspectGitDiff extracts immutable `baseSHA`, `headSHA`, NUL-delimited changed file paths,
// and deterministic `diffSHA256` directly from a trusted Git repository via `SafeGitCommand` (#9).
func InspectGitDiff(ctx context.Context, repoDir, baseRef, headRef string) (baseSHA, headSHA string, files []string, diffSHA256 string, err error) {
	if baseRef == "" {
		baseRef = "main"
	}
	if headRef == "" {
		headRef = "HEAD"
	}
	revParse := func(ref string) (string, error) {
		out, e := tools.SafeGitCommand(ctx, repoDir, nil, "rev-parse", "--verify", ref+"^{commit}").Output()
		if e != nil {
			return "", fmt.Errorf("git rev-parse %q: %w", ref, e)
		}
		return strings.TrimSpace(string(out)), nil
	}
	baseSHA, err = revParse(baseRef)
	if err != nil {
		return "", "", nil, "", err
	}
	headSHA, err = revParse(headRef)
	if err != nil {
		return "", "", nil, "", err
	}

	namesOut, err := tools.SafeGitCommand(ctx, repoDir, nil, "diff", "--no-ext-diff", "--name-only", "-z", baseSHA+".."+headSHA).Output()
	if err != nil {
		return "", "", nil, "", fmt.Errorf("git diff --name-only: %w", err)
	}
	seen := make(map[string]bool)
	for _, entry := range bytes.Split(namesOut, []byte{0}) {
		if len(entry) == 0 {
			continue
		}
		p := string(entry)
		if !seen[p] {
			seen[p] = true
			files = append(files, p)
		}
	}
	sort.Strings(files)

	rawDiff, err := tools.SafeGitCommand(ctx, repoDir, nil, "diff", "--no-ext-diff", "--binary", baseSHA+".."+headSHA).Output()
	if err != nil {
		return "", "", nil, "", fmt.Errorf("git diff --binary: %w", err)
	}
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s..%s\n", baseSHA, headSHA)
	_, _ = h.Write(rawDiff)
	diffSHA256 = hex.EncodeToString(h.Sum(nil))
	return baseSHA, headSHA, files, diffSHA256, nil
}

func validateAgentLeanreinBranch(ref string) (string, error) {
	trimmed := strings.TrimSpace(ref)
	if !policy.IsSafeTargetRef(trimmed) || strings.ContainsRune(trimmed, 0) || strings.HasPrefix(trimmed, "refs/tags/") || strings.HasPrefix(trimmed, "refs/remotes/") {
		return "", fmt.Errorf("%w: invalid branch ref %q", ErrProtectedBranch, ref)
	}
	short := strings.TrimPrefix(trimmed, "refs/heads/")
	if !strings.HasPrefix(short, "leanrein/") || strings.TrimPrefix(short, "leanrein/") == "" {
		return "", fmt.Errorf("%w: got %q", ErrProtectedBranch, ref)
	}
	return short, nil
}

type SCMActionRequest struct {
	ProjectID           string   `json:"project_id"`
	RunID               string   `json:"run_id,omitempty"`
	RepoDir             string   `json:"-"`
	BaseRef             string   `json:"base_ref,omitempty"`
	HeadRef             string   `json:"head_ref,omitempty"`
	BaseSHA             string   `json:"base_sha,omitempty"`
	HeadSHA             string   `json:"head_sha,omitempty"`
	DiffSHA256          string   `json:"diff_sha256,omitempty"`
	TargetKind          string   `json:"target_kind"` // "scm_push" | "scm_pr" | "scm_issue"
	BranchRef           string   `json:"branch_ref"`
	TargetRef           string   `json:"target_ref"`
	ChangedFiles        []string `json:"changed_files"`
	TrustCoreApprovalID string   `json:"trust_core_approval_id,omitempty"`
	MaxAutoIssuesPerDay int      `json:"max_auto_issues_per_day,omitempty"`
}

// ValidateAndRecordSCM enforces Gate-0 path normalization & protection, `branch_ref` AND `target_ref`
// branch restrictions, trusted Git `base..head` diff derivation, atomic 1-time diff-bound
// `trust_core_override` consumption, and fail-closed PR/Issue flood caps inside a single SQLite Tx (#9, #22, #24-3).
func ValidateAndRecordSCM(ctx context.Context, st *store.Store, req SCMActionRequest) (string, error) {
	if req.ProjectID == "" {
		req.ProjectID = "default"
	}
	if req.MaxAutoIssuesPerDay <= 0 {
		req.MaxAutoIssuesPerDay = 3
	}

	// 1. Validate both `branch_ref` AND `target_ref` (#22-3)
	recordedTargetRef := strings.TrimSpace(req.TargetRef)
	switch req.TargetKind {
	case "scm_push":
		shortBr, err := validateAgentLeanreinBranch(req.BranchRef)
		if err != nil {
			return "", err
		}
		if recordedTargetRef != "" {
			shortTarget, tErr := validateAgentLeanreinBranch(recordedTargetRef)
			if tErr != nil || shortTarget != shortBr {
				return "", fmt.Errorf("%w: scm_push target_ref %q must match refs/heads/%s", ErrProtectedBranch, req.TargetRef, shortBr)
			}
		}
		recordedTargetRef = "refs/heads/" + shortBr

	case "scm_pr":
		if _, err := validateAgentLeanreinBranch(req.BranchRef); err != nil {
			return "", err
		}
		if recordedTargetRef == "" {
			recordedTargetRef = "refs/heads/main"
		} else if strings.ContainsAny(recordedTargetRef, "\x00\r\n") {
			return "", fmt.Errorf("%w: malformed scm_pr target_ref", ErrProtectedBranch)
		} else {
			tr := strings.TrimPrefix(recordedTargetRef, "refs/heads/")
			if tr != "main" && tr != "master" && !strings.HasPrefix(tr, "release/") {
				return "", fmt.Errorf("%w: scm_pr target_ref %q must be protected", ErrTrustCoreProtected, req.TargetRef)
			}
			recordedTargetRef = "refs/heads/" + tr
		}
	case "scm_issue":
		if recordedTargetRef == "" {
			recordedTargetRef = "issue"
		}
	default:
		return "", fmt.Errorf("unsupported SCM target_kind %q", req.TargetKind)
	}

	// 2. Authoritative Git `base..head` inspection when RepoDir is a Git repo or BaseRef/HeadRef is requested (#9)
	allFilesMap := make(map[string]bool)
	for _, f := range req.ChangedFiles {
		allFilesMap[f] = true
	}
	baseSHA := strings.TrimSpace(req.BaseSHA)
	headSHA := strings.TrimSpace(req.HeadSHA)
	diffSHA := strings.TrimSpace(req.DiffSHA256)

	hasGit := false
	if req.RepoDir != "" {
		if _, err := os.Lstat(filepath.Join(req.RepoDir, ".git")); err == nil {
			hasGit = true
		}
	}
	if req.BaseRef != "" || req.HeadRef != "" || (hasGit && (req.TargetKind == "scm_push" || req.TargetKind == "scm_pr")) {
		if !hasGit {
			return "", fmt.Errorf("%w: trusted git repository required to verify base_ref/head_ref", ErrTrustCoreProtected)
		}
		hRef := strings.TrimSpace(req.HeadRef)
		if req.TargetKind == "scm_push" || req.TargetKind == "scm_pr" {
			shortBr, err := validateAgentLeanreinBranch(req.BranchRef)
			if err != nil {
				return "", err
			}
			branchRefFull := "refs/heads/" + shortBr
			if hRef == "" {
				hRef = branchRefFull
			} else {
				brSHAOut, err1 := tools.SafeGitCommand(ctx, req.RepoDir, nil, "rev-parse", "--verify", branchRefFull+"^{commit}").Output()
				hSHAOut, err2 := tools.SafeGitCommand(ctx, req.RepoDir, nil, "rev-parse", "--verify", hRef+"^{commit}").Output()
				if err1 != nil || err2 != nil || strings.TrimSpace(string(brSHAOut)) != strings.TrimSpace(string(hSHAOut)) {
					return "", fmt.Errorf("%w: head_ref %q does not match branch_ref %q commit", ErrTrustCoreProtected, hRef, branchRefFull)
				}
			}
		} else if hRef == "" {
			hRef = "HEAD"
		}
		// (#56, #80, #88) Derive merge-base strictly from normalized protected target ref.
		bRef := strings.TrimSpace(req.BaseRef)
		if req.TargetKind == "scm_push" || req.TargetKind == "scm_pr" {
			targetBr := "refs/heads/main"
			if req.TargetKind == "scm_pr" {
				targetBr = recordedTargetRef
			}
			mbOut, mbErr := tools.SafeGitCommand(ctx, req.RepoDir, nil, "merge-base", targetBr, hRef).Output()
			if mbErr != nil {
				return "", fmt.Errorf("%w: merge-base(%s, %s) failed: %v", ErrTrustCoreProtected, targetBr, hRef, mbErr)
			}
			bRef = strings.TrimSpace(string(mbOut))
		} else if bRef == "" {
			bRef = "refs/heads/main"
		}
		gBase, gHead, gFiles, gDiff, gErr := InspectGitDiff(ctx, req.RepoDir, bRef, hRef)
		if gErr != nil {
			return "", fmt.Errorf("%w: %v", ErrTrustCoreProtected, gErr)
		}
		baseSHA, headSHA, diffSHA = gBase, gHead, gDiff
		for _, gf := range gFiles {
			allFilesMap[gf] = true
		}
		if hRef == "HEAD" {
			if dirtyOut, dErr := tools.SafeGitCommand(ctx, req.RepoDir, nil, "diff", "--name-only", "-z", "HEAD").Output(); dErr == nil {
				for _, entry := range bytes.Split(dirtyOut, []byte{0}) {
					if len(entry) > 0 {
						allFilesMap[string(entry)] = true
					}
				}
			}
		}
	}

	var canonicalFiles []string
	var touchedCore []string
	for rawPath := range allFilesMap {
		norm, nErr := NormalizeRepoRelPath(rawPath)
		if nErr != nil {
			return "", fmt.Errorf("%w: %v", ErrTrustCoreProtected, nErr)
		}
		canonicalFiles = append(canonicalFiles, norm)
		if IsTrustCorePath(norm) {
			touchedCore = append(touchedCore, norm)
		}
	}
	sort.Strings(canonicalFiles)
	sort.Strings(touchedCore)

	if len(touchedCore) > 0 {
		if req.TrustCoreApprovalID == "" {
			return "", fmt.Errorf("%w: touched %v", ErrTrustCoreProtected, touchedCore)
		}
		if baseSHA == "" || headSHA == "" || diffSHA == "" {
			return "", fmt.Errorf("%w: base_sha, head_sha, and diff_sha256 required for trust_core_override verification", ErrTrustCoreProtected)
		}
	}

	req.BaseSHA = baseSHA
	req.HeadSHA = headSHA
	req.DiffSHA256 = diffSHA
	req.ChangedFiles = canonicalFiles
	req.TargetRef = recordedTargetRef

	now := time.Now().Unix()
	effID := fmt.Sprintf("scm-%s-%d", req.TargetKind, time.Now().UnixNano())
	payloadBytes, _ := json.Marshal(req)
	sum := sha256.Sum256(payloadBytes)
	reqSHA := hex.EncodeToString(sum[:])
	dayStart := now - (now % 86400)
	expectedOverrideHash := ComputeSCMOverrideArgsHash(baseSHA, headSHA, diffSHA)

	// 3. Single atomic SQLite write transaction: propagate flood-count errors, consume 1-time diff-bound override, and insert external_effects!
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
			if err := tx.QueryRowContext(ctx,
				"SELECT COUNT(*) FROM external_effects WHERE project_id = ? AND target_kind = 'scm_pr' AND status IN ('prepared','confirmed')",
				req.ProjectID,
			).Scan(&openCount); err != nil {
				return err
			}
			if openCount >= maxOpenPRs {
				return fmt.Errorf("%w: open agent PRs %d >= limit %d", ErrRateLimitExceeded, openCount, maxOpenPRs)
			}
			if err := tx.QueryRowContext(ctx,
				"SELECT COUNT(*) FROM external_effects WHERE project_id = ? AND target_kind = 'scm_pr' AND updated_at >= ?",
				req.ProjectID, dayStart,
			).Scan(&dailyCount); err != nil {
				return err
			}
			if dailyCount >= maxDailyPRs {
				return fmt.Errorf("%w: daily agent PRs %d >= limit %d", ErrRateLimitExceeded, dailyCount, maxDailyPRs)
			}
		case "scm_issue":
			var dailyIssues int
			if err := tx.QueryRowContext(ctx,
				"SELECT COUNT(*) FROM external_effects WHERE project_id = ? AND target_kind = 'scm_issue' AND updated_at >= ?",
				req.ProjectID, dayStart,
			).Scan(&dailyIssues); err != nil {
				return err
			}
			if dailyIssues >= req.MaxAutoIssuesPerDay {
				return fmt.Errorf("%w: daily auto issues %d >= limit %d", ErrRateLimitExceeded, dailyIssues, req.MaxAutoIssuesPerDay)
			}
		case "scm_push":
			// validated refs/heads/leanrein/* push
		}

		if len(touchedCore) > 0 {
			res, uErr := tx.ExecContext(ctx,
				`UPDATE approvals
				    SET consumed_by_effect_id = ?
				  WHERE approval_id = ?
				    AND project_id = ?
				    AND action_scope = 'trust_core_override'
				    AND status = 'approved'
				    AND auth_assurance = 'hardware_biometric_visual_diff'
				    AND canonical_args_hash = ?
				    AND consumed_by_effect_id IS NULL
				    AND decided_at >= ?
				    AND idle_expires_at >= ?
				    AND hard_expires_at >= ?`,
				effID, req.TrustCoreApprovalID, req.ProjectID, expectedOverrideHash, now-900, now, now,
			)
			if uErr != nil {
				return fmt.Errorf("%w: %v", ErrTrustCoreProtected, uErr)
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return fmt.Errorf("%w: override %q invalid, expired, already consumed, or not bound to %s",
					ErrTrustCoreProtected, req.TrustCoreApprovalID, expectedOverrideHash)
			}
		}

		runAudit := req.RunID
		var nullRun any
		if req.RunID != "" {
			nullRun = req.RunID
		} else {
			runAudit = "scm-proxy"
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO external_effects(
			   effect_id, project_id, run_id, run_id_audit, session_id_audit, connector_id,
			   target_kind, target_ref, effect_idempotency_key, canonical_req_sha256,
			   durable_payload_json, lease_owner, lease_expires_at, external_receipt_id, status, updated_at
			 ) VALUES (?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, NULL, NULL, NULL, 'prepared', ?)`,
			effID, req.ProjectID, nullRun, runAudit, "sess-"+req.ProjectID,
			req.TargetKind, recordedTargetRef, effID, reqSHA, string(payloadBytes), now,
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
	headSHA = strings.TrimSpace(headSHA)
	if headSHA == "" {
		return 0, errors.New("head_sha is required for merge_queue entry")
	}
	var pos int
	err := st.WithWriteTx(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, "SELECT COALESCE(MAX(position), 0) + 1 FROM merge_queue WHERE project_id = ? AND target_ref = ?", projectID, targetRef).Scan(&pos); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO merge_queue(project_id, target_ref, position, pr_ref, head_sha, status, enqueued_at) VALUES (?, ?, ?, ?, ?, 'queued', ?)`, projectID, targetRef, pos, prRef, headSHA, time.Now().Unix())
		return err
	})
	return pos, err
}

// CompleteMerge transitions a queued PR to `merged` via Lean-generated merge_queue FSM guard (#10, #147).
func CompleteMerge(ctx context.Context, st *store.Store, projectID, prRef, targetRef, headSHA string) error {
	if targetRef == "" {
		targetRef = "main"
	}
	headSHA = strings.TrimSpace(headSHA)
	if prRef == "" || headSHA == "" {
		return errors.New("pr_ref and head_sha are required to complete merge")
	}
	return st.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var curStatus string
		if err := tx.QueryRowContext(ctx, `SELECT status FROM merge_queue WHERE project_id = ? AND pr_ref = ? AND target_ref = ? AND head_sha = ? ORDER BY position DESC LIMIT 1`, projectID, prRef, targetRef, headSHA).Scan(&curStatus); err != nil {
			return fmt.Errorf("live merge_queue entry for (%s, target=%s, head=%s) not found: %w", prRef, targetRef, headSHA, err)
		}
		if policy.IsTerminalMergeQueueStatus(curStatus) || !policy.CanTransitionMergeQueueStatus(curStatus, "merged") {
			return fmt.Errorf("merge_queue.status illegal FSM transition %s -> merged", curStatus)
		}
		res, err := tx.ExecContext(ctx, `UPDATE merge_queue SET status = 'merged' WHERE project_id = ? AND pr_ref = ? AND target_ref = ? AND head_sha = ? AND status = ?`, projectID, prRef, targetRef, headSHA, curStatus)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("live merge_queue entry for (%s, target=%s, head=%s) not found", prRef, targetRef, headSHA)
		}
		return nil
	})
}
