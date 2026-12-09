package tools

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestAtomicPreserveOnMismatchAndSecretExclusion(t *testing.T) {
	orig := "alpha\nbeta\ngamma\n"
	h1 := LineHash("alpha")
	h2 := LineHash("beta")

	// Multi-hunk where hunk 1 matches but hunk 2 has stale hash -> MUST preserve entire buffer!
	got, err := ApplyHashEdit(orig, []EditHunk{
		{StartLine: 1, ExpectedHash: h1, Replacement: "ALPHA_MOD"},
		{StartLine: 2, ExpectedHash: "0000", Replacement: "BETA_MOD"},
	})
	if !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("expected ErrHashMismatch, got %v", err)
	}
	if got != orig {
		t.Fatalf("atomic preservation violated: got %q, want %q", got, orig)
	}

	// Out-of-bounds line index (len+1 = 4) -> preserve untouched
	gotOOB, err := ApplyHashEdit(orig, []EditHunk{
		{StartLine: 4, ExpectedHash: h1, Replacement: "oob"},
	})
	if !errors.Is(err, ErrHashMismatch) || gotOOB != orig {
		t.Fatalf("expected OOB mismatch preservation, got err=%v buf=%q", err, gotOOB)
	}

	// Valid multi-hunk edit succeeds cleanly
	updated, err := ApplyHashEdit(orig, []EditHunk{
		{StartLine: 1, ExpectedHash: h1, Replacement: "ALPHA"},
		{StartLine: 2, ExpectedHash: h2, Replacement: "BETA_1\nBETA_2"},
	})
	if err != nil {
		t.Fatalf("valid ApplyHashEdit failed: %v", err)
	}
	if updated != "ALPHA\nBETA_1\nBETA_2\ngamma\n" {
		t.Fatalf("unexpected edit output: %q", updated)
	}

	// Workspace file edit blocks .env and preserves file on mismatch
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, ".env"), []byte("SECRET=1\n"), 0o600)
	if _, err := ApplyHashEditFile(dir, ".env", nil); !errors.Is(err, ErrForbiddenTarget) {
		t.Fatalf("expected ErrForbiddenTarget on .env, got %v", err)
	}

	if !IsDomainAllowed("api.github.com:443", ".github.com,proxy.golang.org") {
		t.Fatal("expected api.github.com to match .github.com")
	}
	if IsDomainAllowed("evilgithub.com", ".github.com,proxy.golang.org") {
		t.Fatal("evilgithub.com must NOT match .github.com")
	}
}
