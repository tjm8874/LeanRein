package tools

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	leanrein "github.com/tjm8874/LeanRein"
)

var secretEnvNameRe = regexp.MustCompile(`(?i)(^\.env($|\.|rc$|-|_)|\.env$|\.(pem|key|p12|pfx|keystore|jks)$|^state\.db(-wal|-shm)?$)`)

// IsSecretWorktreeFile reports whether a filename or relative path inside a worktree
// is a credential/key/kernel-DB artifact that must be masked from sandbox reads & writes.
func IsSecretWorktreeFile(relPath string) bool {
	clean := filepath.ToSlash(filepath.Clean(relPath))
	if clean == "." || clean == "" {
		return false
	}
	parts := strings.Split(clean, "/")
	for _, p := range parts {
		if p == "secrets" || p == ".leanrein" {
			return true
		}
	}
	base := filepath.Base(clean)
	return secretEnvNameRe.MatchString(base)
}

// SafeGitCommand constructs a hardened host `git` command (#17) that neutralizes
// repository `.git/config` code-execution vectors (`core.fsmonitor`, `core.hooksPath`,
// `core.sshCommand`, `protocol.allow`, `credential.helper`, `diff.external`, `filter.*`)
// and scrubs ambient global/system git configuration and credentials.
func SafeGitCommand(ctx context.Context, dir string, extraEnv []string, gitArgs ...string) *exec.Cmd {
	hardenedArgs := []string{
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.sshCommand=false",
		"-c", "protocol.allow=never",
		"-c", "credential.helper=",
		"-c", "diff.external=",
		"-c", "filter.lfs.clean=",
		"-c", "filter.lfs.smudge=",
		"-c", "filter.lfs.process=",
	}
	hardenedArgs = append(hardenedArgs, gitArgs...)

	cmd := exec.CommandContext(ctx, "git", hardenedArgs...)
	cmd.Dir = dir
	safeTmp := os.TempDir()
	env := []string{
		"PATH=/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin",
		"HOME=" + safeTmp,
		"TMPDIR=" + safeTmp,
		"LANG=en_US.UTF-8",
		"LC_ALL=en_US.UTF-8",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_ATTR_NOSYSTEM=1",
	}
	env = append(env, extraEnv...)
	cmd.Env = env
	return cmd
}

// ResolveGitDirs returns `<resolvedWorktree>/.git` plus any linked-worktree `gitdir`
// and `commondir` real targets so OS sandboxes write-protect all git metadata (#17).
func ResolveGitDirs(resolvedWorktree string) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(p string) {
		if p == "" {
			return
		}
		clean := filepath.Clean(p)
		if !seen[clean] {
			seen[clean] = true
			out = append(out, clean)
		}
		if rp, err := filepath.EvalSymlinks(clean); err == nil && !seen[rp] {
			seen[rp] = true
			out = append(out, rp)
		}
	}

	dotGit := filepath.Join(resolvedWorktree, ".git")
	add(dotGit)

	fi, err := os.Lstat(dotGit)
	if err != nil {
		return out
	}
	// Linked worktrees store a regular `.git` file containing `gitdir: <path>`.
	if fi.Mode().IsRegular() {
		raw, err := os.ReadFile(dotGit)
		if err == nil {
			line := strings.TrimSpace(string(raw))
			if strings.HasPrefix(line, "gitdir:") {
				target := strings.TrimSpace(strings.TrimPrefix(line, "gitdir:"))
				if !filepath.IsAbs(target) {
					target = filepath.Join(resolvedWorktree, target)
				}
				add(target)
				// Also protect parent repository `.git` referenced via `<gitdir>/commondir`.
				if commonRaw, err := os.ReadFile(filepath.Join(target, "commondir")); err == nil {
					common := strings.TrimSpace(string(commonRaw))
					if common != "" {
						if !filepath.IsAbs(common) {
							common = filepath.Join(target, common)
						}
						add(common)
					}
				}
			}
		}
	}
	return out
}

// TrustCoreRelPrefixes extracts top-level protected files and directory prefixes from
// `ci/trust_core.paths` so OS sandboxes enforce read-only immutability locally (#16).
func TrustCoreRelPrefixes() []string {
	seen := make(map[string]bool)
	var out []string
	add := func(rel string) {
		rel = strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(rel)), "./")
		rel = strings.TrimSuffix(rel, "/")
		if rel != "" && rel != "." && !seen[rel] {
			seen[rel] = true
			out = append(out, rel)
		}
	}
	for _, line := range strings.Split(leanrein.TrustCorePathsRaw, "\n") {
		pat := strings.TrimSpace(line)
		if pat == "" || strings.HasPrefix(pat, "#") {
			continue
		}
		if idx := strings.Index(pat, "/**"); idx > 0 {
			add(pat[:idx])
			continue
		}
		if !strings.ContainsAny(pat, "*?[") {
			add(pat)
		}
	}
	// Always protect scripts and workflows in sandboxed executions as well (#16, #22)
	add("scripts")
	add(".github")
	return out
}
