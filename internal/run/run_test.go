package run

import (
	"context"
	"database/sql"
	"os"
	"os/exec"
	"path/filepath"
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
}
