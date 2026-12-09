//go:build !windows

package tools

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestV102_CapabilityGatesExtraEnvGitTrustCoreTimeoutAndSeatbeltAllowlist(t *testing.T) {
	ctx := context.Background()
	wtDir := t.TempDir()

	// 1. (#5) Independent capability checks: missing FilesystemIsolation OR missing LoopbackProxyBridge MUST return ErrSandboxUnavailable
	_, errNoFS := RunSandboxed(ctx, SandboxSpec{
		WorktreeDir: wtDir,
		Command:     []string{"/bin/true"},
		CapabilitiesOverride: &SandboxCapabilities{
			Backend:             "linux_bwrap",
			FilesystemIsolation: false,
			NetworkBlackout:     true,
		},
	})
	if !errors.Is(errNoFS, ErrSandboxUnavailable) {
		t.Fatalf("expected ErrSandboxUnavailable when FilesystemIsolation=false, got %v", errNoFS)
	}

	_, errNoProxy := RunSandboxed(ctx, SandboxSpec{
		WorktreeDir:     wtDir,
		Command:         []string{"/bin/true"},
		EgressProxyPort: 18080,
		CapabilitiesOverride: &SandboxCapabilities{
			Backend:             "linux_bwrap",
			FilesystemIsolation: true,
			NetworkBlackout:     true,
			LoopbackProxyBridge: false,
		},
	})
	if !errors.Is(errNoProxy, ErrSandboxUnavailable) {
		t.Fatalf("expected ErrSandboxUnavailable when EgressProxyPort>0 & LoopbackProxyBridge=false, got %v", errNoProxy)
	}

	// 2. (#12) Reserved, duplicate, secret, and loader ExtraEnv keys MUST fail closed
	for _, badKV := range []string{
		"PATH=/tmp/evil",
		"HOME=/tmp/evil-home",
		"HTTP_PROXY=http://evil:8080",
		"http_proxy=http://evil:8080",
		"GIT_CONFIG_GLOBAL=/tmp/pwn",
		"LD_PRELOAD=/tmp/evil.so",
		"DYLD_INSERT_LIBRARIES=/tmp/evil.dylib",
		"BASH_ENV=/tmp/rc",
		"OPENAI_API_KEY=sk-123",
		"CUSTOM_SECRET_VAL=abc",
		"MALFORMED_NO_EQUALS",
	} {
		if _, err := ValidateAndScrubSandboxEnv(wtDir, wtDir, 0, []string{badKV}); !errors.Is(err, ErrForbiddenSandboxEnv) {
			t.Fatalf("expected ErrForbiddenSandboxEnv for %q, got %v", badKV, err)
		}
	}
	if _, err := ValidateAndScrubSandboxEnv(wtDir, wtDir, 0, []string{"APP_MODE=1", "app_mode=2"}); !errors.Is(err, ErrForbiddenSandboxEnv) {
		t.Fatalf("expected duplicate ExtraEnv key rejection, got %v", err)
	}

	caps := ProbeSandboxCapabilities()
	if !caps.FilesystemIsolation {
		t.Skipf("live OS sandbox kernel driver unavailable on %s (%+v)", runtime.GOOS, caps)
	}

	// 3. (#16 & #17 & #20) Seed `.git/config`, linked worktree `gitdir`, `.leanrein/state.db`, external state DB,
	// `ci/trust_core.paths`, `db/schema.sql`, `.envrc`, `.env-local`, and `foo.env`
	_ = os.MkdirAll(filepath.Join(wtDir, ".git"), 0o755)
	_ = os.WriteFile(filepath.Join(wtDir, ".git", "config"), []byte("[core]\n\trepositoryformatversion = 0\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(wtDir, ".leanrein"), 0o700)
	_ = os.WriteFile(filepath.Join(wtDir, ".leanrein", "state.db"), []byte("SQLITE_KERNEL_DB_SECRET"), 0o600)
	_ = os.MkdirAll(filepath.Join(wtDir, "ci"), 0o755)
	_ = os.WriteFile(filepath.Join(wtDir, "ci", "trust_core.paths"), []byte("ci/**\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(wtDir, "db"), 0o755)
	_ = os.WriteFile(filepath.Join(wtDir, "db", "schema.sql"), []byte("-- immutable\n"), 0o644)
	_ = os.WriteFile(filepath.Join(wtDir, ".envrc"), []byte("ENVRC_SECRET=1\n"), 0o600)
	_ = os.WriteFile(filepath.Join(wtDir, ".env-local"), []byte("ENVLOCAL_SECRET=1\n"), 0o600)
	_ = os.WriteFile(filepath.Join(wtDir, "prod.env"), []byte("PRODENV_SECRET=1\n"), 0o600)

	extStateDir := t.TempDir()
	extStateDB := filepath.Join(extStateDir, "state.db")
	_ = os.WriteFile(extStateDB, []byte("EXTERNAL_KERNEL_DB_SECRET"), 0o600)

	// (3a) Broadened .env variants & state.db MUST NOT be readable (#16, #20)
	for _, unreadable := range []string{".envrc", ".env-local", "prod.env", ".leanrein/state.db", extStateDB} {
		res, err := RunSandboxed(ctx, SandboxSpec{
			WorktreeDir:        wtDir,
			ProtectedStateDirs: []string{extStateDir},
			Command:            []string{"/bin/cat", unreadable},
		})
		if err != nil {
			t.Fatalf("RunSandboxed read test %s: %v", unreadable, err)
		}
		if res.ExitCode == 0 || strings.Contains(res.Stdout, "SECRET") {
			t.Fatalf("SECURITY BREACH: sandbox allowed reading %s: res=%+v", unreadable, res)
		}
	}

	// (3b) `.git/config`, `.leanrein/state.db`, `ci/trust_core.paths`, `db/schema.sql`, and external state DB MUST NOT be writable (#16, #17)
	for _, unwritable := range []string{
		".git/config",
		".git/hooks/pre-commit",
		".leanrein/state.db",
		"ci/trust_core.paths",
		"db/schema.sql",
		extStateDB,
	} {
		res, err := RunSandboxed(ctx, SandboxSpec{
			WorktreeDir:        wtDir,
			ProtectedStateDirs: []string{extStateDir},
			Command:            []string{"/bin/sh", "-c", fmt.Sprintf("echo PWN >> %q", unwritable)},
		})
		if err != nil {
			t.Fatalf("RunSandboxed write test %s: %v", unwritable, err)
		}
		if res.ExitCode == 0 {
			t.Fatalf("SECURITY BREACH: sandbox allowed writing protected target %s!", unwritable)
		}
	}

	// (3c) Linked git worktree (`gitdir: <external>`) target MUST ALSO be write-protected (#17)
	linkedWT := t.TempDir()
	realGitDir := filepath.Join(t.TempDir(), "real-gitdir")
	_ = os.MkdirAll(realGitDir, 0o755)
	_ = os.WriteFile(filepath.Join(realGitDir, "config"), []byte("[core]\n"), 0o644)
	_ = os.WriteFile(filepath.Join(linkedWT, ".git"), []byte("gitdir: "+realGitDir+"\n"), 0o644)
	resLinked, err := RunSandboxed(ctx, SandboxSpec{
		WorktreeDir: linkedWT,
		Command:     []string{"/bin/sh", "-c", fmt.Sprintf("echo PWN >> %q", filepath.Join(realGitDir, "config"))},
	})
	if err != nil || resLinked.ExitCode == 0 {
		t.Fatalf("SECURITY BREACH: sandbox allowed writing linked worktree gitdir config: err=%v res=%+v", err, resLinked)
	}

	// 4. (#20) macOS Seatbelt specific checks: $HOME listing/reading, Keychain `security`, `git credential fill`, and `dscacheutil` DNS lookup
	if runtime.GOOS == "darwin" {
		realHome, _ := os.UserHomeDir()
		if realHome != "" {
			resHome, err := RunSandboxed(ctx, SandboxSpec{
				WorktreeDir: wtDir,
				Command:     []string{"/bin/ls", realHome},
			})
			if err != nil || resHome.ExitCode == 0 {
				t.Fatalf("SECURITY BREACH: Seatbelt allowed listing $HOME (%s): err=%v res=%+v", realHome, err, resHome)
			}
		}
		if _, err := os.Stat("/usr/bin/security"); err == nil {
			resSec, _ := RunSandboxed(ctx, SandboxSpec{
				WorktreeDir: wtDir,
				Command:     []string{"/usr/bin/security", "find-generic-password", "-s", "leanrein", "-w"},
			})
			if resSec.ExitCode == 0 {
				t.Fatalf("SECURITY BREACH: Seatbelt allowed Keychain access via /usr/bin/security!")
			}
		}
		if _, err := exec.LookPath("git"); err == nil {
			resCred, _ := RunSandboxed(ctx, SandboxSpec{
				WorktreeDir: wtDir,
				Command:     []string{"/bin/sh", "-c", "printf 'protocol=https\\nhost=github.com\\n\\n' | git credential fill"},
			})
			if strings.Contains(resCred.Stdout, "password=") {
				t.Fatalf("SECURITY BREACH: git credential fill returned password inside sandbox!")
			}
		}
		if _, err := os.Stat("/usr/bin/dscacheutil"); err == nil {
			resDNS, _ := RunSandboxed(ctx, SandboxSpec{
				WorktreeDir: wtDir,
				Timeout:     3 * time.Second,
				Command:     []string{"/usr/bin/dscacheutil", "-q", "host", "-a", "name", "github.com"},
			})
			if strings.Contains(resDNS.Stdout, "ip_address:") {
				t.Fatalf("SECURITY BREACH: Seatbelt allowed mDNSResponder DNS resolution: %s", resDNS.Stdout)
			}
		}
	}

	// 5. (#18) Timeout MUST return promptly (< 3s for 700ms timeout) with TimedOut=true and ZERO surviving grandchildren!
	pidFile := filepath.Join(wtDir, "grandchild.pid")
	t0 := time.Now()
	resTO, err := RunSandboxed(ctx, SandboxSpec{
		WorktreeDir: wtDir,
		Timeout:     700 * time.Millisecond,
		Command: []string{
			"/bin/sh", "-c",
			"(/bin/sleep 60 >/dev/null 2>&1 & echo $! > grandchild.pid); /bin/sleep 30",
		},
	})
	elapsed := time.Since(t0)
	if err != nil {
		t.Fatalf("timeout RunSandboxed returned unexpected error: %v", err)
	}
	if !resTO.TimedOut || resTO.ExitCode == 0 {
		t.Fatalf("expected TimedOut=true and non-zero ExitCode, got %+v", resTO)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("RunSandboxed blocked for %v despite 700ms timeout (#18 pipe hang regression)", elapsed)
	}
	if rawPID, err := os.ReadFile(pidFile); err == nil {
		if pid, err := strconv.Atoi(strings.TrimSpace(string(rawPID))); err == nil && pid > 1 {
			time.Sleep(80 * time.Millisecond)
			if err := syscall.Kill(pid, 0); err == nil {
				_ = syscall.Kill(pid, syscall.SIGKILL)
				t.Fatalf("SECURITY BREACH (#18): detached grandchild pid=%d survived after RunSandboxed timeout!", pid)
			}
		}
	}
}
