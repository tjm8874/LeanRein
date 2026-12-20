package mcp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tjm8874/LeanRein/internal/capability"
	"github.com/tjm8874/LeanRein/internal/config"
	"github.com/tjm8874/LeanRein/internal/run"
	"github.com/tjm8874/LeanRein/internal/store"
)

func extractText(t *testing.T, res *sdkmcp.CallToolResult) string {
	t.Helper()
	var sb strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*sdkmcp.TextContent); ok {
			sb.WriteString(tc.Text)
		}
	}
	return sb.String()
}

func TestOfficialMCPSDKStreamableHTTPAndGovernanceGuards(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}

	wsDir := t.TempDir()
	if err := st.BootstrapProject(ctx, store.BootstrapParams{
		ProjectID:       "lan-proj",
		RootPath:        wsDir,
		OwnerID:         "human:owner",
		InferenceEgress: "loopback_only",
		ChannelEgress:   "none",
	}); err != nil {
		t.Fatal(err)
	}

	broker := &Broker{
		ProjectID:     "lan-proj",
		WorkspaceRoot: wsDir,
		Cfg:           cfg,
		Store:         st,
		Client:        capability.NewClient(100*time.Millisecond, 5*time.Second),
		Peers:         run.DefaultPeerRegistry(),
	}

	// Spin up a real Streamable HTTP server and connect via official MCP StreamableClientTransport!
	handler := broker.AuthenticatedHTTP(func(context.Context) (string, string) { return "human:owner", "test" })
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("Authorization", "Bearer test")
		handler.ServeHTTP(w, r)
	}))
	defer ts.Close()

	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test-ide", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &sdkmcp.StreamableClientTransport{
		Endpoint:             ts.URL,
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("StreamableClientTransport Connect failed: %v", err)
	}
	defer session.Close()

	// Verify all 6 tools (Toolset A + Toolset B) are advertised
	toolsRes, err := session.ListTools(ctx, nil)
	if err != nil || len(toolsRes.Tools) != 6 {
		t.Fatalf("expected 6 MCP tools, got %d (err=%v)", len(toolsRes.Tools), err)
	}

	// 1. Secret file `.env` context exfiltration attempt blocked
	resSecret, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "consult_peer",
		Arguments: map[string]any{
			"peer":          "local-qwen4",
			"prompt":        "read my env",
			"context_files": []string{".env"},
		},
	})
	if err != nil || !resSecret.IsError || !strings.Contains(extractText(t, resSecret), "secret-path exclusion") {
		t.Fatalf("expected secret-path exclusion error, got err=%v text=%s", err, extractText(t, resSecret))
	}

	// 2. (#95) External cloud peer `grok` without run_id rejected, and with run_id blocked by SQLite 2-axis Egress trigger
	resNoRun, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "consult_peer",
		Arguments: map[string]any{
			"peer":   "grok",
			"prompt": "leak without run_id",
		},
	})
	if err != nil || !resNoRun.IsError || !strings.Contains(extractText(t, resNoRun), "run_id") {
		t.Fatalf("expected #95 run_id requirement error, got err=%v text=%s", err, extractText(t, resNoRun))
	}
	resEgress, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "consult_peer",
		Arguments: map[string]any{
			"peer":   "grok",
			"run_id": "run-egress-1",
			"prompt": "leak to cloud",
		},
	})
	if err != nil || !resEgress.IsError || !strings.Contains(extractText(t, resEgress), "egress") {
		t.Fatalf("expected 2-axis egress block, got err=%v text=%s", err, extractText(t, resEgress))
	}

	// 3. Toolset B idempotency + 409 Conflict + revoked member delivery block
	r1, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "start_scheduled_task",
		Arguments: map[string]any{
			"automation_id": "nightly",
			"fire_slot_key": "2026-12-08T00:00Z",
			"params":        map[string]any{"target": "all"},
		},
	})
	if err != nil || r1.IsError {
		t.Fatalf("start_scheduled_task 1 failed: %v %s", err, extractText(t, r1))
	}
	r2, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "start_scheduled_task",
		Arguments: map[string]any{
			"automation_id": "nightly",
			"fire_slot_key": "2026-12-08T00:00Z",
			"params":        map[string]any{"target": "all"},
		},
	})
	if err != nil || extractText(t, r1) != extractText(t, r2) {
		t.Fatalf("expected idempotent scheduled response, got:\n%s\nvs\n%s", extractText(t, r1), extractText(t, r2))
	}

	// Conflicting params_sha256 on same slot -> 409 Conflict!
	rConflict, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "start_scheduled_task",
		Arguments: map[string]any{
			"automation_id": "nightly",
			"fire_slot_key": "2026-12-08T00:00Z",
			"params":        map[string]any{"target": "TAMPERED"},
		},
	})
	if err == nil && (rConflict == nil || !rConflict.IsError || !strings.Contains(extractText(t, rConflict), "409 Conflict")) {
		t.Fatalf("expected 409 Conflict on tampered params_sha256")
	}

	// Unaffiliated principal blocked by collect_run_result active-role recheck!
	rForbidden, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "collect_run_result",
		Arguments: map[string]any{
			"run_id":       "run-any",
			"principal_id": "human:revoked-stranger",
		},
	})
	if err != nil || !rForbidden.IsError || !strings.Contains(extractText(t, rForbidden), "403 Forbidden") {
		t.Fatalf("expected 403 Forbidden for non-member collect_run_result, got err=%v text=%s", err, extractText(t, rForbidden))
	}
}
