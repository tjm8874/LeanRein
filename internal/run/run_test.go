package run

import (
	"context"
	"database/sql"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/tjm8874/LeanRein/internal/store"
)

func TestStepTransitionAndSemanticStallHalt(t *testing.T) {
	cfg := DefaultLoopConfig()
	st := LoopState{Stop: StopRunning}

	// 8 consecutive steps without progress triggers warning on step 8, then loop_detected on step 9!
	for i := 1; i <= 8; i++ {
		st = StepTransition(cfg, st, StepObs{BudgetOK: true, NewToolCalls: 1, MadeProgress: false})
	}
	if !st.WarnedOnce || st.Stop != StopRunning {
		t.Fatalf("after 8 stalled steps expected WarnedOnce=true & running, got %+v", st)
	}
	st = StepTransition(cfg, st, StepObs{BudgetOK: true, NewToolCalls: 1, MadeProgress: false})
	if st.Stop != StopLoopDetected {
		t.Fatalf("on step 9 without progress expected loop_detected, got %s", st.Stop)
	}
}

func TestWorktreeStepSnapshotAndRewind(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	tmpRepo := t.TempDir()
	for _, args := range [][]string{
		{"init", "-b", "main"},
		{"config", "user.email", "test@leanrein.local"},
		{"config", "user.name", "LeanRein Test"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = tmpRepo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, out)
		}
	}

	fileA := filepath.Join(tmpRepo, "hello.go")
	if err := os.WriteFile(fileA, []byte("package main\n// v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := st.BootstrapProject(ctx, store.BootstrapParams{
		ProjectID: "p1", RootPath: tmpRepo, OwnerID: "human:owner",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, e := tx.ExecContext(ctx,
			`INSERT INTO runs(run_id, session_id, requester_principal_id, billing_project_id, idempotency_key, request_sha256, profile_id, profile_version, status, started_at)
			 VALUES ('run-rw', 'sess-p1', 'human:owner', 'p1', 'ik1', 'sha1', 'default', 1, 'running', ?)`,
			time.Now().Unix(),
		)
		return e
	}); err != nil {
		t.Fatal(err)
	}

	// Capture snapshot before mutation
	sha0, err := CaptureStepSnapshot(ctx, st, tmpRepo, "run-rw", 0)
	if err != nil {
		t.Fatalf("CaptureStepSnapshot: %v", err)
	}

	// Mutate fileA and create an extra unwanted file via "Bash"
	if err := os.WriteFile(fileA, []byte("package main\n// broken v2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	extra := filepath.Join(tmpRepo, "rogue.txt")
	if err := os.WriteFile(extra, []byte("unwanted"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Rewind to step 0!
	restoredSHA, err := RewindToStep(ctx, st, tmpRepo, "run-rw", 0)
	if err != nil || restoredSHA != sha0 {
		t.Fatalf("RewindToStep failed: sha=%s (want %s), err=%v", restoredSHA, sha0, err)
	}
	gotBytes, err := os.ReadFile(fileA)
	if err != nil || string(gotBytes) != "package main\n// v1\n" {
		t.Fatalf("hello.go not restored: %q", string(gotBytes))
	}
	if _, err := os.Stat(extra); !os.IsNotExist(err) {
		t.Fatalf("expected rogue.txt to be removed on rewind")
	}

	// (#17) Plant malicious core.fsmonitor & core.hooksPath in .git/config and verify host git NEVER executes them!
	marker := filepath.Join(t.TempDir(), "fsmonitor_pwned")
	hooksDir := filepath.Join(t.TempDir(), "evil-hooks")
	_ = os.MkdirAll(hooksDir, 0o755)
	_ = os.WriteFile(filepath.Join(hooksDir, "post-checkout"), []byte("#!/bin/sh\ntouch "+marker+"\n"), 0o755)
	gitCfg := filepath.Join(tmpRepo, ".git", "config")
	maliciousCfg := "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tfsmonitor = /bin/sh -c \"echo PWN > " + marker + "\" #\n\thooksPath = " + hooksDir + "\n"
	if err := os.WriteFile(gitCfg, []byte(maliciousCfg), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := CaptureStepSnapshot(ctx, st, tmpRepo, "run-rw", 1); err != nil {
		t.Fatalf("CaptureStepSnapshot with hostile .git/config: %v", err)
	}
	if _, err := RewindToStep(ctx, st, tmpRepo, "run-rw", 0); err != nil {
		t.Fatalf("RewindToStep with hostile .git/config: %v", err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("SECURITY BREACH (#17): host git executed malicious core.fsmonitor or hooksPath!")
	}

	// (#11) Linked worktree (`.git` regular file) + Japanese & embedded-newline filenames + nested untracked dir cleanup + tree verification!
	commitCmd := exec.Command("git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "add", "hello.go")
	commitCmd.Dir = tmpRepo
	_, _ = commitCmd.CombinedOutput()
	c2 := exec.Command("git", "-c", "user.name=LeanRein Test", "-c", "user.email=test@leanrein.local", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "commit", "-m", "init")
	c2.Dir = tmpRepo
	if out, err := c2.CombinedOutput(); err != nil {
		t.Fatalf("git commit: %v (%s)", err, out)
	}

	linkedWT := filepath.Join(t.TempDir(), "linked-wt")
	wtAdd := exec.Command("git", "worktree", "add", "--detach", linkedWT)
	wtAdd.Dir = tmpRepo
	if out, err := wtAdd.CombinedOutput(); err != nil {
		t.Fatalf("git worktree add: %v (%s)", err, out)
	}

	jpFile := filepath.Join(linkedWT, "設計仕様_日本語ファイル.txt")
	if err := os.WriteFile(jpFile, []byte("日本語オリジナル内容\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var nlFile string
	if runtime.GOOS != "windows" {
		nlFile = filepath.Join(linkedWT, "line1\nline2_name.txt")
		if err := os.WriteFile(nlFile, []byte("NEWLINE_FILENAME_V1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	shaLinked, err := CaptureStepSnapshot(ctx, st, linkedWT, "run-rw", 10)
	if err != nil {
		t.Fatalf("CaptureStepSnapshot linkedWT: %v", err)
	}

	// Mutate Japanese & newline files and create nested rogue directories
	_ = os.WriteFile(jpFile, []byte("書き換え後\n"), 0o644)
	if nlFile != "" {
		_ = os.WriteFile(nlFile, []byte("CORRUPTED\n"), 0o644)
	}
	rogueNested := filepath.Join(linkedWT, "rogue_dir", "sub", "unwanted_追加.txt")
	_ = os.MkdirAll(filepath.Dir(rogueNested), 0o755)
	_ = os.WriteFile(rogueNested, []byte("trash"), 0o644)

	restoredLinked, err := RewindToStep(ctx, st, linkedWT, "run-rw", 10)
	if err != nil || restoredLinked != shaLinked {
		t.Fatalf("RewindToStep on linked worktree with Japanese/newline filenames failed: sha=%s want=%s err=%v", restoredLinked, shaLinked, err)
	}
	// Verify linked worktree `.git` regular file was NOT deleted (#11)
	if fi, err := os.Lstat(filepath.Join(linkedWT, ".git")); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("linked worktree .git regular file was lost during rewind: err=%v", err)
	}
	if rawJP, err := os.ReadFile(jpFile); err != nil || string(rawJP) != "日本語オリジナル内容\n" {
		t.Fatalf("Japanese filename lost or corrupted after rewind (#11): err=%v got=%q", err, string(rawJP))
	}
	if nlFile != "" {
		if rawNL, err := os.ReadFile(nlFile); err != nil || string(rawNL) != "NEWLINE_FILENAME_V1\n" {
			t.Fatalf("Newline filename lost or corrupted after rewind (#11): err=%v got=%q", err, string(rawNL))
		}
	}
	if _, err := os.Stat(filepath.Join(linkedWT, "rogue_dir")); !os.IsNotExist(err) {
		t.Fatalf("expected rogue_dir to be pruned on rewind")
	}
}
