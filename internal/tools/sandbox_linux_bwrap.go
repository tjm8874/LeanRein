package tools

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/tjm8874/LeanRein/internal/principal"
)

const netnsRelayEnvKey = "LEANREIN_NETNS_RELAY_CFG"

func init() {
	cfg := os.Getenv(netnsRelayEnvKey)
	if cfg == "" {
		return
	}
	_ = os.Unsetenv(netnsRelayEnvKey)
	runInNetnsLoopbackRelay(cfg)
}

func runInNetnsLoopbackRelay(cfg string) {
	parts := strings.SplitN(cfg, "\n", 2)
	if len(parts) != 2 || len(os.Args) < 2 {
		os.Exit(126)
	}
	port, sockPath := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
	ln, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		fmt.Fprintf(os.Stderr, "leanrein netns loopback relay listen failed: %v\n", err)
		os.Exit(126)
	}
	defer ln.Close()

	if port == "0" && os.Args[1] == "--probe-relay" {
		os.Exit(0)
	}

	go func() {
		for {
			cli, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				up, err := net.DialTimeout("unix", sockPath, 3*time.Second)
				if err != nil {
					return
				}
				defer up.Close()
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(up, c); done <- struct{}{} }()
				go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
				<-done
			}(cli)
		}
	}()

	child := exec.Command(os.Args[1], os.Args[2:]...)
	var cleanEnv []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, netnsRelayEnvKey+"=") {
			cleanEnv = append(cleanEnv, kv)
		}
	}
	child.Env = cleanEnv
	child.Stdin = os.Stdin
	child.Stdout = os.Stdout
	child.Stderr = os.Stderr
	if err := child.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			os.Exit(ee.ExitCode())
		}
		os.Exit(127)
	}
	os.Exit(0)
}

// SandboxCapabilities enumerates independent containment features verified for the host OS (#5).
type SandboxCapabilities struct {
	Backend             string `json:"backend"`
	FilesystemIsolation bool   `json:"filesystem_isolation"`
	ProcessIsolation    bool   `json:"process_isolation"`
	NetworkBlackout     bool   `json:"network_blackout"`
	LoopbackProxyBridge bool   `json:"loopback_proxy_bridge"`
}

var (
	capProbeOnce sync.Once
	cachedCaps   SandboxCapabilities
)

// ProbeSandboxCapabilities checks live kernel support for filesystem isolation and loopback proxy bridging (#5).
func ProbeSandboxCapabilities() SandboxCapabilities {
	capProbeOnce.Do(func() {
		cachedCaps = probeCapabilitiesUncached()
	})
	return cachedCaps
}

func probeCapabilitiesUncached() SandboxCapabilities {
	switch runtime.GOOS {
	case "darwin":
		if _, err := os.Stat("/usr/bin/sandbox-exec"); err == nil {
			return SandboxCapabilities{
				Backend:             "macos_seatbelt",
				FilesystemIsolation: true,
				ProcessIsolation:    true,
				NetworkBlackout:     true,
				LoopbackProxyBridge: true,
			}
		}
		return SandboxCapabilities{Backend: "macos_seatbelt"}

	case "linux":
		bwrapBin, err := exec.LookPath("bwrap")
		if err != nil {
			return SandboxCapabilities{Backend: "linux_bwrap"}
		}
		caps := SandboxCapabilities{Backend: "linux_bwrap"}
		// 1. Live probe filesystem + PID + netns isolation
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		trueBin := "/bin/true"
		if tb, err := exec.LookPath("true"); err == nil {
			trueBin = tb
		}
		baseArgs := append(linuxBaseSystemMounts(), "--die-with-parent", "--unshare-pid", "--unshare-net", "--", trueBin)
		if exec.CommandContext(ctx, bwrapBin, baseArgs...).Run() != nil {
			return caps
		}
		caps.FilesystemIsolation = true
		caps.ProcessIsolation = true
		caps.NetworkBlackout = true

		// 2. Independently probe in-netns loopback proxy bridge capability (#5)
		selfExe, err := os.Executable()
		if err == nil {
			if resolvedExe, err := filepath.EvalSymlinks(selfExe); err == nil {
				selfExe = resolvedExe
			}
			probeArgs := append(linuxBaseSystemMounts(),
				"--die-with-parent", "--unshare-pid", "--unshare-net",
				"--ro-bind", selfExe, "/.leanrein-relay",
				"--setenv", netnsRelayEnvKey, "0\n/tmp/probe.sock",
				"--", "/.leanrein-relay", "--probe-relay",
			)
			if exec.CommandContext(ctx, bwrapBin, probeArgs...).Run() == nil {
				caps.LoopbackProxyBridge = true
			}
		}
		return caps

	default:
		return SandboxCapabilities{Backend: "unsupported_" + runtime.GOOS}
	}
}

func linuxBaseSystemMounts() []string {
	args := []string{
		"--dev", "/dev",
		"--proc", "/proc",
		"--tmpfs", "/tmp",
		"--tmpfs", "/run",
		"--tmpfs", "/var",
		"--ro-bind", "/usr", "/usr",
	}
	for _, sysLink := range []string{"/bin", "/sbin", "/lib", "/lib64", "/lib32"} {
		fi, err := os.Lstat(sysLink)
		if err != nil {
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			if target, err := os.Readlink(sysLink); err == nil {
				args = append(args, "--symlink", target, sysLink)
				continue
			}
		}
		args = append(args, "--ro-bind", sysLink, sysLink)
	}
	for _, etcPath := range []string{
		"/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d",
		"/etc/alternatives", "/etc/ssl", "/etc/ca-certificates",
		"/etc/localtime", "/etc/passwd", "/etc/group",
	} {
		if _, err := os.Stat(etcPath); err == nil {
			args = append(args, "--ro-bind-try", etcPath, etcPath)
		}
	}
	return args
}

func prepareLinuxBwrapCommand(
	runCtx context.Context,
	resolvedWT, resolvedTmp string,
	proxyPort int,
	protectedStateDirs []string,
	command []string,
) (*exec.Cmd, func(), error) {
	bwrapBin, err := exec.LookPath("bwrap")
	if err != nil {
		return nil, nil, fmt.Errorf("%w: bwrap binary missing", ErrSandboxUnavailable)
	}

	// Create 0000 mask file and mask dir inside host temp parent to block secret reads/writes with EACCES
	maskRoot, err := os.MkdirTemp("", "leanrein-bwrap-mask-*")
	if err != nil {
		return nil, nil, err
	}
	maskFile := filepath.Join(maskRoot, "denied-file")
	maskDir := filepath.Join(maskRoot, "denied-dir")
	_ = os.WriteFile(maskFile, nil, 0o000)
	_ = os.MkdirAll(maskDir, 0o000)

	var unixLn net.Listener
	cleanup := func() {
		if unixLn != nil {
			_ = unixLn.Close()
		}
		_ = os.Chmod(maskDir, 0o700)
		_ = os.Chmod(maskFile, 0o600)
		_ = os.RemoveAll(maskRoot)
	}

	args := append(linuxBaseSystemMounts(),
		"--die-with-parent",
		"--new-session",
		"--unshare-pid",
		"--unshare-net",
		"--unshare-uts",
		"--unshare-ipc",
		"--bind", resolvedTmp, resolvedTmp,
		"--bind", resolvedWT, resolvedWT,
		"--chdir", resolvedWT,
	)

	// 1. Read-only mount `.git` (and linked worktree gitdir/commondir if inside mounted paths) (#17)
	for _, gp := range ResolveGitDirs(resolvedWT) {
		if _, err := os.Lstat(gp); err == nil {
			args = append(args, "--ro-bind", gp, gp)
		}
	}
	// 2. Read-only mount all `ci/trust_core.paths` targets inside worktree (#16)
	for _, rel := range TrustCoreRelPrefixes() {
		p := filepath.Join(resolvedWT, filepath.FromSlash(rel))
		if _, err := os.Lstat(p); err == nil {
			args = append(args, "--ro-bind", p, p)
		}
	}
	// 2b. Pin ancestor dirs of trust-core paths read-only so `mv internal internal.orig` cannot swap trust core (#45)
	tcAncestors := map[string]bool{}
	tcExact := map[string]bool{}
	for _, rel := range TrustCoreRelPrefixes() {
		norm := filepath.ToSlash(filepath.Clean(rel))
		tcExact[norm] = true
		for parent := filepath.Dir(filepath.FromSlash(norm)); parent != "." && parent != "/" && parent != ""; parent = filepath.Dir(parent) {
			tcAncestors[filepath.ToSlash(parent)] = true
		}
	}
	for anc := range tcAncestors {
		ancAbs := filepath.Join(resolvedWT, filepath.FromSlash(anc))
		if fi, err := os.Stat(ancAbs); err == nil && fi.IsDir() {
			args = append(args, "--ro-bind", ancAbs, ancAbs)
			if entries, err := os.ReadDir(ancAbs); err == nil {
				for _, ent := range entries {
					childRel := anc + "/" + ent.Name()
					if !tcExact[childRel] && !tcAncestors[childRel] {
						childAbs := filepath.Join(ancAbs, ent.Name())
						args = append(args, "--bind", childAbs, childAbs)
					}
				}
			}
		}
	}
	// 3. Mask unreadable secrets (`.env*`, `.ssh`, `.aws`, `.npmrc`, `.netrc`, `api.token`, `secrets/`, `.leanrein/`, `*.key`, `*.pem`) (#16, #20, #24-7, #45)
	_ = filepath.WalkDir(resolvedWT, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil || path == resolvedWT {
			return nil
		}
		rel, err := filepath.Rel(resolvedWT, path)
		if err != nil {
			return nil
		}
		if d.IsDir() && rel == ".git" {
			return filepath.SkipDir
		}
		if d.IsDir() && (d.Name() == "secrets" || d.Name() == ".leanrein" || d.Name() == ".ssh" || d.Name() == ".aws" || d.Name() == ".gnupg") {
			args = append(args, "--ro-bind", maskDir, path)
			return filepath.SkipDir
		}
		if !d.IsDir() && (IsSecretWorktreeFile(rel) || principal.IsForbiddenSecretPath(rel)) {
			args = append(args, "--ro-bind", maskFile, path)
		}
		return nil
	})
	for _, sd := range protectedStateDirs {
		if sd == "" {
			continue
		}
		if rsd, err := filepath.EvalSymlinks(sd); err == nil {
			sd = rsd
		}
		if strings.HasPrefix(sd, resolvedWT+"/") {
			if fi, err := os.Stat(sd); err == nil {
				if fi.IsDir() {
					args = append(args, "--ro-bind", maskDir, sd)
				} else {
					args = append(args, "--ro-bind", maskFile, sd)
				}
			}
		}
	}

	// 4. Optional loopback EgressProxy bridge over Unix socket into `--unshare-net` (#5)
	if proxyPort > 0 {
		selfExe, err := os.Executable()
		if err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("%w: cannot resolve executable for netns proxy relay", ErrSandboxUnavailable)
		}
		if resolvedExe, err := filepath.EvalSymlinks(selfExe); err == nil {
			selfExe = resolvedExe
		}
		sockPath := filepath.Join(resolvedTmp, ".lr-egress.sock")
		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("listen unix proxy bridge: %w", err)
		}
		unixLn = ln
		hostProxyAddr := fmt.Sprintf("127.0.0.1:%d", proxyPort)
		go func() {
			for {
				uConn, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					pConn, err := net.DialTimeout("tcp", hostProxyAddr, 3*time.Second)
					if err != nil {
						return
					}
					defer pConn.Close()
					done := make(chan struct{}, 2)
					go func() { _, _ = io.Copy(pConn, c); done <- struct{}{} }()
					go func() { _, _ = io.Copy(c, pConn); done <- struct{}{} }()
					<-done
				}(uConn)
			}
		}()

		args = append(args,
			"--ro-bind", selfExe, "/.leanrein-relay",
			"--setenv", netnsRelayEnvKey, fmt.Sprintf("%d\n%s", proxyPort, sockPath),
			"--", "/.leanrein-relay",
		)
		args = append(args, command...)
	} else {
		args = append(args, "--")
		args = append(args, command...)
	}

	return exec.CommandContext(runCtx, bwrapBin, args...), cleanup, nil
}
