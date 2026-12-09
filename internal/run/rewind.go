package run

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tjm8874/LeanRein/internal/store"
	"github.com/tjm8874/LeanRein/internal/tools"
)

// CaptureStepSnapshot records the exact worktree filesystem tree (including untracked
// and modified files) using a temporary GIT_INDEX_FILE so the user's staging area
// is untouched, and persists `(run_id, step_no, tree_sha)` into SQLite `step_snapshots`.
func CaptureStepSnapshot(ctx context.Context, st *store.Store, worktreeDir, runID string, stepNo int) (string, error) {
	tmpIdx, err := os.CreateTemp("", "leanrein-idx-*")
	if err != nil {
		return "", err
	}
	tmpIdxPath := tmpIdx.Name()
	_ = tmpIdx.Close()
	// Remove empty file so git initializes a fresh index cleanly
	_ = os.Remove(tmpIdxPath)
	defer os.Remove(tmpIdxPath)

	idxEnv := []string{"GIT_INDEX_FILE=" + tmpIdxPath}

	addCmd := tools.SafeGitCommand(ctx, worktreeDir, idxEnv, "add", "-A")
	if out, err := addCmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("git add -A (temp index): %w (%s)", err, strings.TrimSpace(string(out)))
	}

	wtCmd := tools.SafeGitCommand(ctx, worktreeDir, idxEnv, "write-tree")
	out, err := wtCmd.Output()
	if err != nil {
		return "", fmt.Errorf("git write-tree: %w", err)
	}
	treeSHA := strings.TrimSpace(string(out))

	if st != nil && runID != "" {
		err = st.WithWriteTx(ctx, func(tx *sql.Tx) error {
			_, e := tx.ExecContext(ctx,
				`INSERT OR REPLACE INTO step_snapshots(run_id, step_no, tree_sha, env_blob_id, created_at)
				 VALUES (?, ?, ?, NULL, ?)`,
				runID, stepNo, treeSHA, time.Now().Unix(),
			)
			return e
		})
		if err != nil {
			return "", fmt.Errorf("save step_snapshot: %w", err)
		}
	}
	return treeSHA, nil
}

// RewindToStep deterministically restores the worktree to the exact git tree SHA
// recorded at `(run_id, step_no)` (LeanRein.HashEdit.rewind_restores_exact_tree).
func RewindToStep(ctx context.Context, st *store.Store, worktreeDir, runID string, stepNo int) (string, error) {
	var treeSHA string
	if err := st.DB().QueryRowContext(ctx,
		"SELECT tree_sha FROM step_snapshots WHERE run_id = ? AND step_no = ?",
		runID, stepNo,
	).Scan(&treeSHA); err != nil {
		return "", fmt.Errorf("snapshot (run=%s, step=%d) not found: %w", runID, stepNo, err)
	}

	tmpIdx, err := os.CreateTemp("", "leanrein-rewind-idx-*")
	if err != nil {
		return "", err
	}
	tmpIdxPath := tmpIdx.Name()
	_ = tmpIdx.Close()
	_ = os.Remove(tmpIdxPath)
	defer os.Remove(tmpIdxPath)

	idxEnv := []string{"GIT_INDEX_FILE=" + tmpIdxPath}

	rtCmd := tools.SafeGitCommand(ctx, worktreeDir, idxEnv, "read-tree", treeSHA)
	if out, err := rtCmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("git read-tree %s: %w (%s)", treeSHA, err, strings.TrimSpace(string(out)))
	}

	coCmd := tools.SafeGitCommand(ctx, worktreeDir, idxEnv, "checkout-index", "-a", "-f")
	if out, err := coCmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("git checkout-index: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	// Remove files created after the snapshot that do not exist in `treeSHA`
	lsCmd := tools.SafeGitCommand(ctx, worktreeDir, nil, "ls-tree", "-r", "--name-only", treeSHA)
	treeOut, err := lsCmd.Output()
	if err != nil {
		return "", err
	}
	keep := make(map[string]bool)
	for _, line := range strings.Split(strings.TrimSpace(string(treeOut)), "\n") {
		if line != "" {
			keep[filepath.Clean(line)] = true
		}
	}

	_ = filepath.WalkDir(worktreeDir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		rel, err := filepath.Rel(worktreeDir, path)
		if err != nil || rel == "." {
			return nil
		}
		if d.IsDir() && (rel == ".git" || rel == ".leanrein") {
			return filepath.SkipDir
		}
		if !d.IsDir() && !keep[filepath.Clean(rel)] {
			_ = os.Remove(path)
		}
		return nil
	})
	return treeSHA, nil
}
