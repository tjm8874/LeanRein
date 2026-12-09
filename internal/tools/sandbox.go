package tools

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

var ErrSandboxUnavailable = errors.New("OS containment sandbox unavailable: fail-closed per LeanRein §4.2")

type SandboxSpec struct {
	WorktreeDir     string
	Command         []string
	EgressProxyPort int // 0 = total network blackout; >0 = loopback proxy only
	Timeout         time.Duration
	ExtraEnv        []string
}

type SandboxResult struct {
	Backend    string `json:"backend"` // "macos_seatbelt" | "linux_unshare_netns"
	ExitCode   int    `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	DurationMS int64  `json:"duration_ms"`
}

// BuildSeatbeltProfile generates an Apple SBPL (`sandbox-exec`) containment profile (§4.2)
// enforcing:
//  1. 100% block on reading user credentials (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.gemini`, Keychains)
//     and workspace secrets (`.env*`, `secrets/**`, `*.pem`, `*.key`),
//  2. Write containment strictly inside `resolvedWorktree` and `resolvedTmp` (blocking `.git/hooks` & `.env`),
//  3. Complete direct network & DNS denial (allowing ONLY `localhost:<proxyPort>` if `proxyPort > 0`).
func BuildSeatbeltProfile(resolvedWorktree, resolvedTmp, homeDir string, proxyPort int) string {
	esc := func(s string) string {
		return strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`)
	}
	var b strings.Builder
	b.WriteString("(version 1)\n")
	b.WriteString("(deny default)\n")
	b.WriteString("(allow process*)\n")
	b.WriteString("(allow signal (target self))\n")
	b.WriteString("(allow sysctl-read)\n")
	b.WriteString("(allow mach-lookup)\n")
	b.WriteString("(allow ipc-posix-shm*)\n")
	b.WriteString("(allow file-read*)\n")

	// Last-match-wins in SBPL: explicit secret read denials override base file-read*!
	if homeDir != "" {
		for _, secDir := range []string{".ssh", ".aws", ".gnupg", ".gemini", ".config/gh", ".kube", "Library/Keychains"} {
			p := filepath.Join(homeDir, secDir)
			if rp, err := filepath.EvalSymlinks(p); err == nil {
				p = rp
			}
			fmt.Fprintf(&b, "(deny file-read* (subpath \"%s\"))\n", esc(p))
		}
	}
	fmt.Fprintf(&b, "(deny file-read* (subpath \"%s\"))\n", esc(filepath.Join(resolvedWorktree, "secrets")))
	b.WriteString(`(deny file-read-data (regex #"(/|^)\.env(\..+)?$"))` + "\n")
	b.WriteString(`(deny file-read-data (regex #"\.(pem|key|p12|pfx)$"))` + "\n")

	// File writes permitted ONLY inside isolated worktree and private temp dir
	fmt.Fprintf(&b, "(allow file-write* (subpath \"%s\") (subpath \"%s\") (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/tty\"))\n",
		esc(resolvedWorktree), esc(resolvedTmp))
	fmt.Fprintf(&b, "(deny file-write* (subpath \"%s\"))\n", esc(filepath.Join(resolvedWorktree, ".git/hooks")))
	fmt.Fprintf(&b, "(deny file-write* (subpath \"%s\"))\n", esc(filepath.Join(resolvedWorktree, "secrets")))
	b.WriteString(`(deny file-write* (regex #"(/|^)\.env(\..+)?$"))` + "\n")

	// Direct network & raw DNS denied by default; optionally allow loopback Egress Proxy port only
	if proxyPort > 0 {
		fmt.Fprintf(&b, "(allow network-outbound (remote tcp \"localhost:%d\"))\n", proxyPort)
	}
	return b.String()
}

// ScrubbedSandboxEnv strips ambient credentials/tokens from subprocess environment (§4.2).
func ScrubbedSandboxEnv(worktreeDir, privateTmp string, proxyPort int, extra []string) []string {
	env := []string{
		"PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
		"HOME=" + privateTmp,
		"TMPDIR=" + privateTmp,
		"LANG=en_US.UTF-8",
		"LC_ALL=en_US.UTF-8",
		"GIT_TERMINAL_PROMPT=0",
	}
	if proxyPort > 0 {
		px := fmt.Sprintf("http://127.0.0.1:%d", proxyPort)
		env = append(env,
			"HTTP_PROXY="+px,
			"HTTPS_PROXY="+px,
			"http_proxy="+px,
			"https_proxy="+px,
			"NO_PROXY=",
			"no_proxy=",
		)
	}
	forbiddenPrefixes := []string{
		"OPENAI_", "ANTHROPIC_", "OPENROUTER_", "GEMINI_", "GOOGLE_API_",
		"GITHUB_TOKEN=", "GH_TOKEN=", "AWS_", "SSH_AUTH_SOCK=", "ANTIGRAVITY_CSRF_",
	}
	for _, kv := range extra {
		blocked := false
		upper := strings.ToUpper(kv)
		for _, pre := range forbiddenPrefixes {
			if strings.HasPrefix(upper, pre) {
				blocked = true
				break
			}
		}
		if !blocked {
			env = append(env, kv)
		}
	}
	return env
}

// RunSandboxed executes a subprocess inside the OS containment boundary (fail-closed if unsupported).
func RunSandboxed(ctx context.Context, spec SandboxSpec) (SandboxResult, error) {
	if len(spec.Command) == 0 {
		return SandboxResult{}, errors.New("empty sandbox command")
	}
	if spec.WorktreeDir == "" {
		return SandboxResult{}, errors.New("sandbox worktree_dir is required")
	}
	absWT, err := filepath.Abs(spec.WorktreeDir)
	if err != nil {
		return SandboxResult{}, err
	}
	resolvedWT, err := filepath.EvalSymlinks(absWT)
	if err != nil {
		return SandboxResult{}, err
	}
	privTmp, err := os.MkdirTemp("", "leanrein-sbx-*")
	if err != nil {
		return SandboxResult{}, err
	}
	defer os.RemoveAll(privTmp)
	resolvedTmp, err := filepath.EvalSymlinks(privTmp)
	if err != nil {
		resolvedTmp = privTmp
	}

	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var cmd *exec.Cmd
	var backend string

	switch runtime.GOOS {
	case "darwin":
		sbBin := "/usr/bin/sandbox-exec"
		if _, err := os.Stat(sbBin); err != nil {
			return SandboxResult{}, fmt.Errorf("%w: %s missing", ErrSandboxUnavailable, sbBin)
		}
		realHome, _ := os.UserHomeDir()
		profile := BuildSeatbeltProfile(resolvedWT, resolvedTmp, realHome, spec.EgressProxyPort)
		args := append([]string{"-p", profile, "--"}, spec.Command...)
		cmd = exec.CommandContext(runCtx, sbBin, args...)
		backend = "macos_seatbelt"

	case "linux":
		unshareBin, err := exec.LookPath("unshare")
		if err != nil || spec.EgressProxyPort > 0 {
			if err != nil {
				return SandboxResult{}, fmt.Errorf("%w: linux unshare not found", ErrSandboxUnavailable)
			}
		}
		args := append([]string{"-Urn", "--"}, spec.Command...)
		cmd = exec.CommandContext(runCtx, unshareBin, args...)
		backend = "linux_unshare_netns"

	default:
		return SandboxResult{}, fmt.Errorf("%w: kernel sandbox driver required on %s", ErrSandboxUnavailable, runtime.GOOS)
	}

	cmd.Dir = resolvedWT
	cmd.Env = ScrubbedSandboxEnv(resolvedWT, resolvedTmp, spec.EgressProxyPort, spec.ExtraEnv)
	configureProcessGroup(cmd)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	t0 := time.Now()
	runErr := cmd.Run()
	dur := time.Since(t0).Milliseconds()

	exitCode := 0
	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			killProcessGroup(cmd)
			return SandboxResult{Backend: backend, ExitCode: -1, Stdout: stdout.String(), Stderr: stderr.String(), DurationMS: dur}, runErr
		}
	}
	return SandboxResult{
		Backend:    backend,
		ExitCode:   exitCode,
		Stdout:     stdout.String(),
		Stderr:     stderr.String(),
		DurationMS: dur,
	}, nil
}
