// Command leanrein is the Pure-Go Sovereign Multi-LLM Control Plane CLI & MCP Broker.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tjm8874/LeanRein/internal/api"
	"github.com/tjm8874/LeanRein/internal/capability"
	"github.com/tjm8874/LeanRein/internal/config"
	"github.com/tjm8874/LeanRein/internal/mcp"
	"github.com/tjm8874/LeanRein/internal/router"
	"github.com/tjm8874/LeanRein/internal/run"
	"github.com/tjm8874/LeanRein/internal/session"
	"github.com/tjm8874/LeanRein/internal/store"
	"github.com/tjm8874/LeanRein/internal/tools"
)

const Version = "1.19.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	args := os.Args[2:]

	if cmd == "version" || cmd == "--version" || cmd == "-v" {
		fmt.Printf("leanrein v%s (pure-go sqlite kernel)\n", Version)
		return
	}

	ctx := context.Background()
	if err := dispatchCLI(ctx, cmd, args); err != nil {
		fmt.Fprintf(os.Stderr, "leanrein %s error: %v\n", cmd, err)
		os.Exit(1)
	}
}

func dispatchCLI(ctx context.Context, cmd string, args []string) error {
	switch cmd {
	case "init":
		fs := flag.NewFlagSet("init", flag.ExitOnError)
		proj := fs.String("project", "default", "project ID")
		egress := fs.String("egress", "cloud_allowed", "inference_egress (loopback_only|trusted_lan_only|cloud_allowed)")
		_ = fs.Parse(args)
		rt, err := openRuntime(ctx, *proj, *egress)
		if err != nil {
			return err
		}
		defer rt.Store.Close()
		reg, tot, trg, err := rt.Store.SchemaCounts(ctx)
		if err != nil {
			return err
		}
		fmt.Printf("[LeanRein v%s] initialized project=%q db=%s (tables=%d/%d, triggers=%d)\n",
			Version, *proj, rt.DBPath, reg, tot, trg)
		return nil

	case "status":
		fs := flag.NewFlagSet("status", flag.ExitOnError)
		proj := fs.String("project", "default", "project ID")
		_ = fs.Parse(args)
		rt, err := openRuntime(ctx, *proj, "")
		if err != nil {
			return err
		}
		defer rt.Store.Close()
		decOK := rt.Client.ProbeReachable("http://127.0.0.1:8081/v1")
		wrkOK := rt.Client.ProbeReachable("http://127.0.0.1:8082/v1")
		_, errOR := capability.ResolveSecret("keychain:leanrein/openrouter_api_key")
		return printJSON(map[string]any{
			"version":                   Version,
			"project_id":                *proj,
			"db_path":                   rt.DBPath,
			"local_decision_8081_ready": decOK,
			"local_qwen4_8082_ready":    wrkOK,
			"openrouter_keychain_ready": errOR == nil,
			"instruction_files":         session.InspectInstructionFiles(rt.WorkspaceRoot),
		})

	case "usage":
		fs := flag.NewFlagSet("usage", flag.ExitOnError)
		proj := fs.String("project", "default", "project ID")
		_ = fs.Parse(args)
		rt, err := openRuntime(ctx, *proj, "")
		if err != nil {
			return err
		}
		defer rt.Store.Close()
		rep, err := rt.Store.GetUsageReport(ctx, *proj)
		if err != nil {
			return err
		}
		return printJSON(map[string]any{
			"project_id":           *proj,
			"daily_cap_micro_usd":  rt.Cfg.Security.DailyCloudBudgetMicroUSD.Setting,
			"remaining_micro_usd":  rt.Cfg.Security.DailyCloudBudgetMicroUSD.Setting - (rep.SettledMicroUSD + rep.ReservedMicro),
			"accounting_day_usage": rep,
		})

	case "prompt-size":
		cwd, _ := os.Getwd()
		agentsRaw, _ := os.ReadFile(filepath.Join(cwd, "AGENTS.md"))
		slots, total := session.AssemblePromptPrefix(session.PrefixSlots{
			System:       "LeanRein v1.19.0 Sovereign Multi-LLM Control Plane",
			AgentProfile: "Follow Deterministic First, Prose Last.",
			AgentsMD:     string(agentsRaw),
		})
		return printJSON(map[string]any{"slots": slots, "total_approx_tokens": total})

	case "devices":
		fs := flag.NewFlagSet("devices", flag.ExitOnError)
		proj := fs.String("project", "default", "project ID")
		revoke := fs.String("revoke", "", "revoke device_id")
		_ = fs.Parse(args)
		rt, err := openRuntime(ctx, *proj, "")
		if err != nil {
			return err
		}
		defer rt.Store.Close()
		if *revoke != "" {
			if err := rt.Store.RevokeDevice(ctx, *revoke); err != nil {
				return err
			}
			return printJSON(map[string]any{"revoked_device_id": *revoke})
		}
		rows, err := rt.Store.DB().QueryContext(ctx,
			"SELECT device_id, principal_id, device_kind, device_label, biometric_capable, visual_diff_capable, status FROM paired_devices")
		if err != nil {
			return err
		}
		defer rows.Close()
		var list []map[string]any
		for rows.Next() {
			var id, pid, kind, label, st string
			var bio, vis int
			if rows.Scan(&id, &pid, &kind, &label, &bio, &vis, &st) == nil {
				list = append(list, map[string]any{"device_id": id, "principal_id": pid, "kind": kind, "label": label, "biometric": bio == 1, "visual_diff": vis == 1, "status": st})
			}
		}
		return printJSON(map[string]any{"devices": list})

	case "hash-show":
		if len(args) < 1 {
			return fmt.Errorf("usage: leanrein hash-show <file>")
		}
		raw, err := os.ReadFile(args[0])
		if err != nil {
			return err
		}
		fmt.Print(tools.FormatAnchored(string(raw)))
		return nil

	case "egress":
		cfg, err := config.LoadDefault()
		if err != nil {
			return err
		}
		return printJSON(map[string]any{
			"allowed_domains":       strings.Split(cfg.EgressProxy.AllowedDomains.Setting, ","),
			"unknown_domain_action": cfg.EgressProxy.UnknownDomainAction.Setting,
		})

	case "sandbox-exec":
		if len(args) == 0 {
			return fmt.Errorf("usage: leanrein sandbox-exec <cmd> [args...]")
		}
		cwd, _ := os.Getwd()
		dbPath := resolveStateDBPath("default")
		res, err := tools.RunSandboxed(ctx, tools.SandboxSpec{
			WorktreeDir:        cwd,
			Command:            args,
			Timeout:            30 * time.Second,
			ProtectedStateDirs: []string{filepath.Dir(dbPath), dbPath, filepath.Join(cwd, ".leanrein")},
		})
		if err != nil {
			return err
		}
		return printJSON(res)

	case "ask":
		fs := flag.NewFlagSet("ask", flag.ExitOnError)
		proj := fs.String("project", "default", "project ID")
		cloudPeer := fs.String("cloud-peer", "grok", "fallback cloud peer when Jev escalates")
		maxTok := fs.Int("max-tokens", 400, "max output tokens")
		_ = fs.Parse(args)
		prompt := strings.TrimSpace(strings.Join(fs.Args(), " "))
		if prompt == "" {
			return fmt.Errorf("usage: leanrein ask [flags] <prompt>")
		}
		rt, err := openRuntime(ctx, *proj, "")
		if err != nil {
			return err
		}
		defer rt.Store.Close()
		var infEg string
		_ = rt.Store.DB().QueryRowContext(ctx, "SELECT inference_egress FROM projects WHERE id = ?", *proj).Scan(&infEg)
		jev := &router.JevRouter{
			Client: rt.Client,
			DecisionEndpoint: capability.Endpoint{
				ID: "local-decision", Dialect: capability.DialectOpenAICompat,
				BaseURL: "http://127.0.0.1:8081/v1", CredentialRef: "none",
				DefaultModel: "decision-qwen3.5-4b-q8", ModelFamily: "qwen", TrustZone: "loopback",
			},
			MinDecisionConfBps: int(rt.Cfg.Routing.MinDecisionConfBps.Setting),
		}
		dec, err := jev.Decide(ctx, prompt, config.InferenceEgress(infEg), 0)
		if err != nil {
			return err
		}
		chosenPeer := "local-qwen4"
		if dec.Target == router.TargetCloudPeer {
			chosenPeer = *cloudPeer
		}
		res, err := run.ConsultPeer(ctx, rt.Store, rt.Client, rt.Peers, run.ConsultRequest{
			ProjectID: *proj, WorkspaceRoot: rt.WorkspaceRoot, PeerKey: chosenPeer,
			Prompt: prompt, MaxTokens: *maxTok, DailyCapMicro: rt.Cfg.Security.DailyCloudBudgetMicroUSD.Setting,
		})
		if err != nil {
			return err
		}
		return printJSON(map[string]any{"jev_route": dec, "response": res})

	case "consult":
		fs := flag.NewFlagSet("consult", flag.ExitOnError)
		proj := fs.String("project", "default", "project ID")
		peer := fs.String("peer", "local-qwen4", "peer key (local-qwen4|grok|gpt|claude|gemini)")
		model := fs.String("model", "", "optional model override")
		files := fs.String("files", "", "comma-separated workspace context files")
		maxTok := fs.Int("max-tokens", 512, "max output tokens")
		_ = fs.Parse(args)
		prompt := strings.TrimSpace(strings.Join(fs.Args(), " "))
		if prompt == "" {
			return fmt.Errorf("usage: leanrein consult --peer <peer> <prompt>")
		}
		rt, err := openRuntime(ctx, *proj, "")
		if err != nil {
			return err
		}
		defer rt.Store.Close()
		var ctxFiles []string
		for _, f := range strings.Split(*files, ",") {
			if tf := strings.TrimSpace(f); tf != "" {
				ctxFiles = append(ctxFiles, tf)
			}
		}
		res, err := run.ConsultPeer(ctx, rt.Store, rt.Client, rt.Peers, run.ConsultRequest{
			ProjectID: *proj, WorkspaceRoot: rt.WorkspaceRoot, PeerKey: *peer, ModelOverride: *model,
			Prompt: prompt, ContextFiles: ctxFiles, MaxTokens: *maxTok, DailyCapMicro: rt.Cfg.Security.DailyCloudBudgetMicroUSD.Setting,
		})
		if err != nil {
			return err
		}
		return printJSON(res)

	case "review":
		fs := flag.NewFlagSet("review", flag.ExitOnError)
		proj := fs.String("project", "default", "project ID")
		revs := fs.String("reviewers", "grok,gpt", "comma-separated distinct reviewer peers")
		minFam := fs.Int("min-families", 3, "minimum distinct model families including lead")
		file := fs.String("file", "", "workspace file to review")
		_ = fs.Parse(args)
		rt, err := openRuntime(ctx, *proj, "")
		if err != nil {
			return err
		}
		defer rt.Store.Close()
		artifactText := strings.TrimSpace(strings.Join(fs.Args(), " "))
		if *file != "" {
			raw, err := os.ReadFile(filepath.Join(rt.WorkspaceRoot, filepath.Clean(*file)))
			if err != nil {
				return err
			}
			artifactText = string(raw)
		}
		if artifactText == "" {
			return fmt.Errorf("usage: leanrein review --file <path> OR leanrein review '<snippet>'")
		}
		var peerList []string
		for _, p := range strings.Split(*revs, ",") {
			if tp := strings.TrimSpace(p); tp != "" {
				peerList = append(peerList, tp)
			}
		}
		res, err := run.RunCrossFamilyReview(ctx, rt.Store, rt.Client, rt.Peers, run.BlindReviewRequest{
			ProjectID: *proj, ArtifactText: artifactText, ReviewerPeers: peerList,
			MinDistinctFamilies: *minFam, DailyCapMicro: rt.Cfg.Security.DailyCloudBudgetMicroUSD.Setting,
		})
		if err != nil {
			return err
		}
		return printJSON(res)

	case "mcp-serve":
		fs := flag.NewFlagSet("mcp-serve", flag.ExitOnError)
		proj := fs.String("project", "default", "project ID scope for MCP broker")
		principalID := fs.String("principal", "", "explicit stdio identity for collect_run_result")
		ws := fs.String("workspace", "", "optional workspace root override (defaults to CWD)")
		_ = fs.Parse(args)
		rt, err := openRuntimeAt(ctx, *proj, "", *ws)
		if err != nil {
			return err
		}
		defer rt.Store.Close()
		broker := &mcp.Broker{
			ProjectID: *proj, WorkspaceRoot: rt.WorkspaceRoot, Cfg: rt.Cfg,
			Store: rt.Store, Client: rt.Client, Peers: rt.Peers,
		}
		return broker.ServeStdioAs(ctx, *principalID)

	case "serve":
		fs := flag.NewFlagSet("serve", flag.ExitOnError)
		proj := fs.String("project", "default", "project ID")
		addr := fs.String("addr", "", "override listen address")
		_ = fs.Parse(args)
		rt, err := openRuntime(ctx, *proj, "")
		if err != nil {
			return err
		}
		defer rt.Store.Close()
		bind := rt.Cfg.Server.BindAddr.Setting
		if *addr != "" {
			bind = *addr
		}
		broker := &mcp.Broker{
			ProjectID: *proj, WorkspaceRoot: rt.WorkspaceRoot, Cfg: rt.Cfg,
			Store: rt.Store, Client: rt.Client, Peers: rt.Peers,
		}
		tokenPath := filepath.Join(filepath.Dir(rt.DBPath), "api.token")
		adminTok, err := api.LoadOrCreateAdminTokenFile(tokenPath)
		if err != nil {
			return err
		}
		authMgr := api.NewAuthManager(adminTok)
		authMgr.BindAddr = bind
		srv := &api.Server{
			ProjectID: *proj, WorkspaceRoot: rt.WorkspaceRoot, Cfg: rt.Cfg,
			Store: rt.Store, Client: rt.Client, Broker: broker,
			Auth: authMgr, StartedAt: time.Now(),
		}
		fmt.Fprintf(os.Stderr, "[LeanRein v%s] Public API v1 listening on http://%s (0600 auth token: %s)\n", Version, bind, tokenPath)
		return http.ListenAndServe(bind, srv.Handler())

	default:
		printUsage()
		return fmt.Errorf("unknown subcommand %q", cmd)
	}
}

type runtimeEnv struct {
	DBPath        string
	WorkspaceRoot string
	Cfg           *config.Config
	Store         *store.Store
	Client        *capability.Client
	Peers         run.PeerRegistry
}

func resolveStateDBPath(projectID string) string {
	if envPath := strings.TrimSpace(os.Getenv("LEANREIN_DB_PATH")); envPath != "" {
		return envPath
	}
	safeProj := filepath.Base(strings.TrimSpace(projectID))
	if safeProj == "" || safeProj == "." || safeProj == "/" {
		safeProj = "default"
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); xdg != "" {
		return filepath.Join(xdg, "leanrein", safeProj, "state.db")
	}
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		return filepath.Join(cfgDir, "leanrein", safeProj, "state.db")
	}
	return filepath.Join(os.TempDir(), "leanrein-state", safeProj, "state.db")
}

func openRuntime(ctx context.Context, projectID, egressOverride string) (*runtimeEnv, error) {
	return openRuntimeAt(ctx, projectID, egressOverride, "")
}

func openRuntimeAt(ctx context.Context, projectID, egressOverride, wsOverride string) (*runtimeEnv, error) {
	cwd := strings.TrimSpace(wsOverride)
	if cwd == "" {
		var err error
		cwd, err = os.Getwd()
		if err != nil {
			return nil, err
		}
	}
	if abs, err := filepath.Abs(cwd); err == nil {
		cwd = abs
	}
	cfg, err := config.LoadDefault()
	if err != nil {
		return nil, err
	}
	dbPath := resolveStateDBPath(projectID)
	st, err := store.Open(dbPath)
	if err != nil {
		return nil, err
	}
	infEgress := egressOverride
	if infEgress == "" {
		infEgress = cfg.Security.MaxInferenceEgress.Setting
	}
	dailyBudget := cfg.Security.DailyCloudBudgetMicroUSD.Setting
	if err := st.BootstrapProject(ctx, store.BootstrapParams{
		ProjectID: projectID, ProjectName: "LeanRein (" + projectID + ")",
		RootPath: cwd, OwnerID: "human:owner",
		InferenceEgress: infEgress, ChannelEgress: cfg.Security.MaxChannelConnectorEgr.Setting,
		ProjectDailyMicroUSD: dailyBudget,
		ProjectDailyBudget:   &dailyBudget,
	}); err != nil {
		_ = st.Close()
		return nil, err
	}
	dialMS := time.Duration(cfg.Routing.ProbeDialTimeoutMS.Setting) * time.Millisecond
	ttftMS := time.Duration(cfg.Routing.PrefillTTFTTimeoutMS.Setting) * time.Millisecond
	return &runtimeEnv{
		DBPath: dbPath, WorkspaceRoot: cwd, Cfg: cfg, Store: st,
		Client: capability.NewClient(dialMS, ttftMS+30*time.Second),
		Peers:  run.DefaultPeerRegistry(),
	}, nil
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func printUsage() {
	fmt.Fprintln(os.Stderr, `LeanRein v1.19.0 — Pure-Go Sovereign Multi-LLM Control Plane
Usage:
  leanrein version
  leanrein init        [--project <id>] [--egress loopback_only|trusted_lan_only|cloud_allowed]
  leanrein status      [--project <id>]
  leanrein usage       [--project <id>]
  leanrein prompt-size (7-slot Prefix-Cache token breakdown)
  leanrein devices     [--project <id>] [--revoke <device_id>]
  leanrein hash-show   <file> (Render 1-based LINE#HASH anchors)
  leanrein egress      (Inspect allowed_domains & unknown_domain_action)
  leanrein sandbox-exec <cmd> [args...] (Run subprocess inside OS Seatbelt/netns sandbox)
  leanrein ask         [--project <id>] <prompt>
  leanrein consult     [--peer local-qwen4|grok|gpt|claude|gemini] [--files a.go,b.go] <prompt>
  leanrein review      [--reviewers grok,gpt] [--file <path> | '<snippet>']
  leanrein mcp-serve   [--project <id>] [--principal <member-id>]
  leanrein serve       [--project <id>] [--addr 127.0.0.1:8420]`)
}
