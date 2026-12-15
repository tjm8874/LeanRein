package tools

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

var (
	ErrSandboxUnavailable  = errors.New("OS containment sandbox unavailable: fail-closed per LeanRein §4.2")
	ErrForbiddenSandboxEnv = errors.New("forbidden or reserved key in sandbox ExtraEnv")
)

var validEnvKeyRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

type SandboxSpec struct {
	WorktreeDir          string
	Command              []string
	EgressProxyPort      int // 0 = total network blackout; >0 = loopback proxy only
	Timeout              time.Duration
	ExtraEnv             []string
	ProtectedStateDirs   []string
	CapabilitiesOverride *SandboxCapabilities // optional test hook for #5 capability rejection
}

type SandboxResult struct {
	Backend    string `json:"backend"` // "macos_seatbelt" | "linux_bwrap"
	ExitCode   int    `json:"exit_code"`
	TimedOut   bool   `json:"timed_out"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	DurationMS int64  `json:"duration_ms"`
}

// BuildSeatbeltProfile preserves the 4-argument helper while delegating to the hardened allowlist profile.
func BuildSeatbeltProfile(resolvedWorktree, resolvedTmp, homeDir string, proxyPort int) string {
	return BuildSeatbeltProfileFull(resolvedWorktree, resolvedTmp, homeDir, proxyPort, nil)
}

// BuildSeatbeltProfileFull generates a strict allowlist Apple SBPL (`sandbox-exec`) containment profile
// addressing #16, #17, and #20:
//  1. Explicit Mach `global-name` allowlist (blocking `mDNSResponder` DNS exfil & `SecurityServer` Keychain),
//  2. Default-deny `file-read*` (allowing OS system runtimes, `resolvedWorktree`, and `resolvedTmp` only;
//     blocking `$HOME` files like `~/.netrc`, `~/.git-credentials`, `~/.docker/config.json`, Keychains,
//     state DBs, and `.env` / `.envrc` / `.env-*` / `*.env` / `*.key` / `*.pem`),
//  3. Strict write denial on the entire `.git` directory (and linked-worktree `gitdir`), `.leanrein`,
//     state DB directories, and `ci/trust_core.paths`.
func BuildSeatbeltProfileFull(resolvedWorktree, resolvedTmp, homeDir string, proxyPort int, protectedStateDirs []string) string {
	esc := func(s string) string {
		return strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`)
	}
	var b strings.Builder
	b.WriteString("(version 1)\n")
	b.WriteString("(deny default)\n")
	b.WriteString("(allow process*)\n")
	b.WriteString("(allow signal (target self))\n")
	b.WriteString("(allow sysctl-read)\n")
	b.WriteString("(allow ipc-posix-shm*)\n")

	// Minimal Mach service allowlist — intentionally excludes com.apple.mDNSResponder* and SecurityServer/securityd (#20)
	b.WriteString("(allow mach-lookup\n")
	for _, svc := range []string{
		"com.apple.system.logger",
		"com.apple.system.notification_center",
		"com.apple.system.opendirectoryd.libinfo",
		"com.apple.logd",
		"com.apple.bsd.dirhelper",
		"com.apple.trustd",
		"com.apple.trustd.agent",
		"com.apple.CoreServices.coreservicesd",
	} {
		fmt.Fprintf(&b, "  (global-name \"%s\")\n", svc)
	}
	b.WriteString(")\n")

	// Allow metadata stat on ancestor directory literals only (enables getcwd/realpath without directory listing of $HOME)
	ancestors := make(map[string]bool)
	var addAncestors func(p string)
	addAncestors = func(p string) {
		for cur := filepath.Clean(p); cur != "" && cur != "."; {
			ancestors[cur] = true
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
	}
	addAncestors(resolvedWorktree)
	addAncestors(resolvedTmp)
	b.WriteString("(allow file-read-metadata (literal \"/\")")
	for anc := range ancestors {
		if anc != "/" {
			fmt.Fprintf(&b, " (literal \"%s\")", esc(anc))
		}
	}
	b.WriteString(")\n")

	// Root mount & symlinks (/ -> root inode for dyld, /var -> private/var, /etc -> private/etc, /tmp -> private/tmp)
	b.WriteString("(allow file-read* (literal \"/\") (literal \"/private\") (literal \"/var\") (literal \"/etc\") (literal \"/tmp\"))\n")

	// Allowlist OS runtime & read-only toolchain subpaths — NEVER $HOME (#20)
	b.WriteString("(allow file-read*\n")
	for _, sysPath := range []string{
		"/System", "/usr", "/bin", "/sbin", "/dev",
		"/Library/Apple", "/Library/Frameworks", "/Library/Preferences/Logging",
		"/private/etc/localtime", "/private/etc/ssl",
		"/private/var/db/timezone", "/private/var/select",
		"/opt/homebrew/bin", "/opt/homebrew/Cellar", "/opt/homebrew/opt", "/opt/homebrew/lib", "/opt/homebrew/share",
	} {
		fmt.Fprintf(&b, "  (subpath \"%s\")\n", esc(sysPath))
	}
	fmt.Fprintf(&b, "  (subpath \"%s\")\n  (subpath \"%s\")\n)\n", esc(resolvedWorktree), esc(resolvedTmp))

	// Explicit read denials inside worktree & state dirs (last-match-wins in SBPL)
	if homeDir != "" {
		rh := homeDir
		if p, err := filepath.EvalSymlinks(homeDir); err == nil {
			rh = p
		}
		if rh != resolvedWorktree && !strings.HasPrefix(resolvedWorktree, rh+"/") {
			fmt.Fprintf(&b, "(deny file-read* (subpath \"%s\"))\n", esc(rh))
		}
	}
	for _, denySub := range append([]string{
		filepath.Join(resolvedWorktree, "secrets"),
		filepath.Join(resolvedWorktree, ".leanrein"),
	}, protectedStateDirs...) {
		if denySub == "" {
			continue
		}
		if rp, err := filepath.EvalSymlinks(denySub); err == nil {
			denySub = rp
		}
		fmt.Fprintf(&b, "(deny file-read* (literal \"%s\") (subpath \"%s\"))\n", esc(denySub), esc(denySub))
	}
	b.WriteString(`(deny file-read* (regex #"(/|^)\.env($|\.|rc$|-|_)") (regex #"\.env$"))` + "\n")
	b.WriteString(`(deny file-read* (regex #"(/|^)(\.npmrc|\.netrc|\.git-credentials|api\.token)$") (regex #"(/|^)(\.ssh|\.aws|\.gnupg)(/|$)"))` + "\n")
	b.WriteString(`(deny file-read* (regex #"\.(pem|key|p12|pfx|keystore|jks)$") (regex #"(/|^)state\.db(-wal|-shm)?$"))` + "\n")

	// File writes permitted ONLY inside isolated worktree and private temp dir
	fmt.Fprintf(&b, "(allow file-write* (subpath \"%s\") (subpath \"%s\") (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/tty\"))\n",
		esc(resolvedWorktree), esc(resolvedTmp))

	// Write-deny the entire `.git` directory and any linked-worktree `gitdir`/`commondir` (#17)
	for _, gp := range ResolveGitDirs(resolvedWorktree) {
		fmt.Fprintf(&b, "(deny file-write* (literal \"%s\") (subpath \"%s\"))\n", esc(gp), esc(gp))
	}
	// Write-deny `.leanrein`, `secrets`, `protectedStateDirs`, and all `ci/trust_core.paths` targets + ancestor rename (#16, #45)
	for _, wp := range append([]string{
		filepath.Join(resolvedWorktree, ".leanrein"),
		filepath.Join(resolvedWorktree, "secrets"),
	}, protectedStateDirs...) {
		if wp != "" {
			fmt.Fprintf(&b, "(deny file-write* (literal \"%s\") (subpath \"%s\"))\n", esc(wp), esc(wp))
		}
	}
	tcAnc := map[string]bool{}
	for _, rel := range TrustCoreRelPrefixes() {
		tp := filepath.Join(resolvedWorktree, filepath.FromSlash(rel))
		fmt.Fprintf(&b, "(deny file-write* (literal \"%s\") (subpath \"%s\"))\n", esc(tp), esc(tp))
		for parent := filepath.Dir(filepath.FromSlash(rel)); parent != "." && parent != "/" && parent != ""; parent = filepath.Dir(parent) {
			if !tcAnc[parent] {
				tcAnc[parent] = true
				ap := filepath.Join(resolvedWorktree, parent)
				fmt.Fprintf(&b, "(deny file-write-unlink (literal \"%s\"))\n", esc(ap))
			}
		}
	}
	b.WriteString(`(deny file-write* (regex #"(/|^)\.env($|\.|rc$|-|_)") (regex #"\.env$") (regex #"\.(pem|key|p12|pfx|keystore|jks)$"))` + "\n")

	if proxyPort > 0 {
		fmt.Fprintf(&b, "(allow network-outbound (remote tcp \"localhost:%d\"))\n", proxyPort)
	}
	return b.String()
}

// ValidateAndScrubSandboxEnv builds the deterministic subprocess environment and rejects
// any attempt by `ExtraEnv` to override reserved keys or smuggle credentials/hooks (#12, #20).
func ValidateAndScrubSandboxEnv(worktreeDir, privateTmp string, proxyPort int, extra []string) ([]string, error) {
	_ = worktreeDir
	env := []string{
		"PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
		"HOME=" + privateTmp,
		"TMPDIR=" + privateTmp,
		"LANG=en_US.UTF-8",
		"LC_ALL=en_US.UTF-8",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_ATTR_NOSYSTEM=1",
		"GIT_CONFIG_COUNT=3",
		"GIT_CONFIG_KEY_0=credential.helper",
		"GIT_CONFIG_VALUE_0=",
		"GIT_CONFIG_KEY_1=core.fsmonitor",
		"GIT_CONFIG_VALUE_1=false",
		"GIT_CONFIG_KEY_2=core.hooksPath",
		"GIT_CONFIG_VALUE_2=/dev/null",
	}
	if proxyPort > 0 {
		px := fmt.Sprintf("http://127.0.0.1:%d", proxyPort)
		env = append(env,
			"HTTP_PROXY="+px, "HTTPS_PROXY="+px,
			"http_proxy="+px, "https_proxy="+px,
			"NO_PROXY=", "no_proxy=",
		)
	}

	reservedKeys := map[string]bool{
		"PATH": true, "HOME": true, "TMPDIR": true, "TMP": true, "TEMP": true,
		"USER": true, "LOGNAME": true, "SHELL": true, "LANG": true, "LC_ALL": true,
		"HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true, "NO_PROXY": true,
		"ENV": true, "BASH_ENV": true, "CDPATH": true, "IFS": true, "PROMPT_COMMAND": true,
		"PYTHONPATH": true, "NODE_OPTIONS": true, "RUBYOPT": true, "PERL5OPT": true, "GOFLAGS": true,
	}
	forbiddenKeyPrefixes := []string{
		"GIT_", "LD_", "DYLD_", "CGO_", "SSH_", "GPG_", "AWS_", "AZURE_", "GCP_", "GCLOUD_",
		"OPENAI_", "ANTHROPIC_", "OPENROUTER_", "GEMINI_", "GOOGLE_", "GITHUB_", "GH_",
		"LEANREIN_", "ANTIGRAVITY_", "XDG_", "DBUS_", "SECURITY",
	}
	forbiddenSubstrings := []string{"TOKEN", "SECRET", "PASSWORD", "PASSWD", "API_KEY", "APIKEY", "CREDENTIAL", "PRIVATE_KEY", "PROXY"}

	seenExtra := make(map[string]bool)
	for _, kv := range extra {
		if strings.ContainsRune(kv, 0) {
			return nil, fmt.Errorf("%w: NUL byte in env entry", ErrForbiddenSandboxEnv)
		}
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			return nil, fmt.Errorf("%w: malformed env entry %q", ErrForbiddenSandboxEnv, kv)
		}
		rawKey := kv[:eq]
		if !validEnvKeyRe.MatchString(rawKey) {
			return nil, fmt.Errorf("%w: invalid env key %q", ErrForbiddenSandboxEnv, rawKey)
		}
		upperKey := strings.ToUpper(rawKey)
		if reservedKeys[upperKey] || seenExtra[upperKey] {
			return nil, fmt.Errorf("%w: reserved or duplicate key %q", ErrForbiddenSandboxEnv, rawKey)
		}
		for _, pre := range forbiddenKeyPrefixes {
			if strings.HasPrefix(upperKey, pre) {
				return nil, fmt.Errorf("%w: forbidden prefix on key %q", ErrForbiddenSandboxEnv, rawKey)
			}
		}
		for _, sub := range forbiddenSubstrings {
			if strings.Contains(upperKey, sub) {
				return nil, fmt.Errorf("%w: sensitive key name %q", ErrForbiddenSandboxEnv, rawKey)
			}
		}
		seenExtra[upperKey] = true
		env = append(env, kv)
	}
	return env, nil
}

// ScrubbedSandboxEnv drops any rejected `extra` keys while preserving reserved base keys (#12).
func ScrubbedSandboxEnv(worktreeDir, privateTmp string, proxyPort int, extra []string) []string {
	var validExtra []string
	for _, kv := range extra {
		if _, err := ValidateAndScrubSandboxEnv(worktreeDir, privateTmp, proxyPort, []string{kv}); err == nil {
			validExtra = append(validExtra, kv)
		}
	}
	env, _ := ValidateAndScrubSandboxEnv(worktreeDir, privateTmp, proxyPort, validExtra)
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
	realHome, _ := os.UserHomeDir()
	resolvedHome := realHome
	if realHome != "" {
		if rh, err := filepath.EvalSymlinks(realHome); err == nil {
			resolvedHome = rh
		}
	}
	if resolvedWT == "/" || (resolvedHome != "" && resolvedWT == resolvedHome) {
		return SandboxResult{}, errors.New("refusing to use '/' or '$HOME' directly as sandbox worktree_dir")
	}

	// Path-based mounts cannot protect other names of the same inode (#208).
	if err := filepath.WalkDir(resolvedWT, checkWorktreeLinks); err != nil {
		return SandboxResult{}, err
	}

	// Independently verify required backend capabilities (#5)
	caps := ProbeSandboxCapabilities()
	if spec.CapabilitiesOverride != nil {
		caps = *spec.CapabilitiesOverride
	}
	if !caps.FilesystemIsolation || !caps.NetworkBlackout {
		return SandboxResult{}, fmt.Errorf("%w: backend=%s lacks filesystem/network containment", ErrSandboxUnavailable, caps.Backend)
	}
	if spec.EgressProxyPort > 0 && !caps.LoopbackProxyBridge {
		return SandboxResult{}, fmt.Errorf("%w: backend=%s lacks loopback proxy bridge capability", ErrSandboxUnavailable, caps.Backend)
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

	scrubbedEnv, err := ValidateAndScrubSandboxEnv(resolvedWT, resolvedTmp, spec.EgressProxyPort, spec.ExtraEnv)
	if err != nil {
		return SandboxResult{}, err
	}

	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var cmd *exec.Cmd
	var extraCleanup func()

	switch caps.Backend {
	case "macos_seatbelt":
		profile := BuildSeatbeltProfileFull(resolvedWT, resolvedTmp, resolvedHome, spec.EgressProxyPort, spec.ProtectedStateDirs)
		args := append([]string{"-p", profile, "--"}, spec.Command...)
		cmd = exec.CommandContext(runCtx, "/usr/bin/sandbox-exec", args...)

	case "linux_bwrap":
		var bErr error
		cmd, extraCleanup, bErr = prepareLinuxBwrapCommand(runCtx, resolvedWT, resolvedTmp, spec.EgressProxyPort, spec.ProtectedStateDirs, spec.Command)
		if bErr != nil {
			return SandboxResult{}, bErr
		}

	default:
		return SandboxResult{}, fmt.Errorf("%w: unsupported sandbox backend %q", ErrSandboxUnavailable, caps.Backend)
	}
	if extraCleanup != nil {
		defer extraCleanup()
	}

	cmd.Dir = resolvedWT
	cmd.Env = scrubbedEnv
	configureProcessGroup(cmd)
	cmd.Cancel = func() error {
		killProcessGroup(cmd)
		return nil
	}
	cmd.WaitDelay = 250 * time.Millisecond
	defer killProcessGroup(cmd)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	t0 := time.Now()
	runErr := cmd.Run()
	dur := time.Since(t0).Milliseconds()
	// Always reap the entire process group unconditionally so background children never outlive RunSandboxed (#18)
	killProcessGroup(cmd)

	timedOut := errors.Is(runCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil
	exitCode := 0
	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else if !timedOut {
			return SandboxResult{Backend: caps.Backend, ExitCode: -1, Stdout: stdout.String(), Stderr: stderr.String(), DurationMS: dur}, runErr
		}
	}
	if timedOut && exitCode == 0 {
		exitCode = -1
	}
	return SandboxResult{
		Backend:    caps.Backend,
		ExitCode:   exitCode,
		TimedOut:   timedOut,
		Stdout:     stdout.String(),
		Stderr:     stderr.String(),
		DurationMS: dur,
	}, nil
}

// Reject aliases even when the other link lies outside the worktree.
func checkWorktreeLinks(path string, d os.DirEntry, err error) error {
	if err != nil || !d.Type().IsRegular() {
		return err
	}
	fi, err := d.Info()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return nil
	}
	n := fileLinkCount(fi)
	if runtime.GOOS == "windows" {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		n = fileLinkCountFile(f)
	}
	if n != 1 {
		return fmt.Errorf("sandbox refused hard link: %s", path)
	}
	return nil
}
