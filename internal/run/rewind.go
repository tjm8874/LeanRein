package run

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/tjm8874/LeanRein/internal/store"
	"github.com/tjm8874/LeanRein/internal/tools"
)

func computeWorktreeTreeSHA(ctx context.Context, worktreeDir string) (string, error) {
	tmpIdx, err := os.CreateTemp("", "leanrein-idx-*")
	if err != nil {
		return "", err
	}
	tmpIdxPath := tmpIdx.Name()
	_ = tmpIdx.Close()
	_ = os.Remove(tmpIdxPath)
	defer os.Remove(tmpIdxPath)

	idxEnv := []string{"GIT_INDEX_FILE=" + tmpIdxPath}

	// Exclude nested Git repositories from temp-index capture so Rewind never deletes or fails on them (#46)
	addArgs := []string{"add", "-A", "--", "."}
	_ = filepath.WalkDir(worktreeDir, func(path string, d os.DirEntry, wErr error) error {
		if wErr != nil || !d.IsDir() || path == worktreeDir {
			return nil
		}
		rel, err := filepath.Rel(worktreeDir, path)
		if err != nil {
			return nil
		}
		if rel == ".git" || rel == ".leanrein" {
			return filepath.SkipDir
		}
		if _, gErr := os.Lstat(filepath.Join(path, ".git")); gErr == nil {
			addArgs = append(addArgs, ":!"+filepath.ToSlash(rel))
			return filepath.SkipDir
		}
		return nil
	})
	addCmd := tools.SafeGitCommand(ctx, worktreeDir, idxEnv, addArgs...)
	if out, err := addCmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("git add -A (temp index): %w (%s)", err, strings.TrimSpace(string(out)))
	}

	wtCmd := tools.SafeGitCommand(ctx, worktreeDir, idxEnv, "write-tree")
	out, err := wtCmd.Output()
	if err != nil {
		return "", fmt.Errorf("git write-tree: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

// CaptureStepSnapshot records the exact worktree filesystem tree (including untracked
// and modified files) using a temporary GIT_INDEX_FILE so the user's staging area
// is untouched, and persists `(run_id, step_no, tree_sha)` into SQLite `step_snapshots`.
func CaptureStepSnapshot(ctx context.Context, st *store.Store, worktreeDir, runID string, stepNo int) (string, error) {
	treeSHA, err := computeWorktreeTreeSHA(ctx, worktreeDir)
	if err != nil {
		return "", err
	}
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
// recorded at `(run_id, step_no)` (LeanRein.HashEdit.rewind_restores_exact_tree),
// handling NUL-delimited UTF-8/Japanese/newline filenames via `ls-tree -z`,
// preserving linked-worktree `.git` regular files, propagating filesystem errors,
// and verifying the post-rewind tree SHA matches `treeSHA` (#11).
func RewindToStep(ctx context.Context, st *store.Store, worktreeDir, runID string, stepNo int, expected ...string) (string, error) {
	var treeSHA string
	if err := st.DB().QueryRowContext(ctx,
		"SELECT tree_sha FROM step_snapshots WHERE run_id = ? AND step_no = ?",
		runID, stepNo,
	).Scan(&treeSHA); err != nil {
		return "", fmt.Errorf("snapshot (run=%s, step=%d) not found: %w", runID, stepNo, err)
	}

	if len(expected) > 0 && expected[0] != "" && expected[0] != treeSHA {
		return "", fmt.Errorf("reviewed snapshot changed")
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

	// NUL-delimited `git ls-tree -r -z` avoids C-escaping/quoting bugs on Japanese or newline filenames (#11)
	lsCmd := tools.SafeGitCommand(ctx, worktreeDir, nil, "ls-tree", "-r", "-z", "--name-only", treeSHA)
	treeOut, err := lsCmd.Output()
	if err != nil {
		return "", fmt.Errorf("git ls-tree -z %s: %w", treeSHA, err)
	}
	keepFiles := make(map[string]bool)
	keepDirs := make(map[string]bool)
	for _, entry := range bytes.Split(treeOut, []byte{0}) {
		if len(entry) == 0 {
			continue
		}
		rel := filepath.FromSlash(string(entry))
		keepFiles[rel] = true
		for dir := filepath.Dir(rel); dir != "." && dir != ""; dir = filepath.Dir(dir) {
			keepDirs[dir] = true
		}
	}

	// Collect `.gitignore`d files so Rewind NEVER deletes ignored user files or nested repos (#46)
	ignoredFiles := make(map[string]bool)
	ignoredDirs := make(map[string]bool)
	if ignOut, err := tools.SafeGitCommand(ctx, worktreeDir, nil, "ls-files", "--others", "--ignored", "--exclude-standard", "-z").Output(); err == nil {
		for _, entry := range bytes.Split(ignOut, []byte{0}) {
			if len(entry) == 0 {
				continue
			}
			rel := filepath.FromSlash(strings.TrimSuffix(string(entry), "/"))
			ignoredFiles[rel] = true
			for dir := filepath.Dir(rel); dir != "." && dir != ""; dir = filepath.Dir(dir) {
				ignoredDirs[dir] = true
			}
		}
	}

	var candidateDirs []string
	walkErr := filepath.WalkDir(worktreeDir, func(path string, d os.DirEntry, wErr error) error {
		if wErr != nil {
			return wErr
		}
		rel, err := filepath.Rel(worktreeDir, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		// Preserve `.git` (both standard `.git/` directory AND linked-worktree `.git` file!) and `.leanrein` (#11)
		if rel == ".git" || rel == ".leanrein" {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			// Preserve nested Git repositories (directories containing `.git`) and ignored dirs (#46)
			if _, gErr := os.Lstat(filepath.Join(path, ".git")); gErr == nil {
				return filepath.SkipDir
			}
			if ignoredFiles[rel] {
				return filepath.SkipDir
			}
			if !keepDirs[rel] && !ignoredDirs[rel] {
				candidateDirs = append(candidateDirs, path)
			}
			return nil
		}
		if !keepFiles[rel] && !ignoredFiles[rel] {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("remove untracked file %s: %w", rel, err)
			}
		}
		return nil
	})
	if walkErr != nil {
		return "", walkErr
	}

	// Remove empty untracked directories deepest-first (ignore non-empty dirs holding preserved ignored/nested repos)
	sort.Slice(candidateDirs, func(i, j int) bool {
		return len(candidateDirs[i]) > len(candidateDirs[j])
	})
	for _, dirPath := range candidateDirs {
		_ = os.Remove(dirPath)
	}

	// Recompute post-rewind worktree tree SHA and verify exact match with saved `treeSHA` (#11)
	actualSHA, err := computeWorktreeTreeSHA(ctx, worktreeDir)
	if err != nil {
		return "", fmt.Errorf("verify post-rewind tree: %w", err)
	}
	if actualSHA != treeSHA {
		return "", fmt.Errorf("post-rewind tree mismatch: got %s, expected %s", actualSHA, treeSHA)
	}
	return actualSHA, nil
}
