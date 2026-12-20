package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/auth"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tjm8874/LeanRein/internal/config"
	"github.com/tjm8874/LeanRein/internal/store"
)

func TestMCPBoundaries221(t *testing.T) {
	ctx := context.Background()
	req := &sdk.CallToolRequest{Extra: &sdk.RequestExtra{TokenInfo: &auth.TokenInfo{UserID: "human:owner"}}}
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"p", "q"} {
		if err = st.BootstrapProject(ctx, store.BootstrapParams{ProjectID: p}); err != nil {
			t.Fatal(err)
		}
	}
	b := &Broker{Store: st, ProjectID: "p", Cfg: cfg}
	task := StartScheduledTaskArgs{AutomationID: "job", FireSlotKey: "slot"}
	res, _, err := b.handleStartScheduledTask(ctx, req, task)
	if err != nil || res.IsError {
		t.Fatalf("schedule: %v %+v", err, res)
	}
	var run RunIDArgs
	if err = json.Unmarshal([]byte(extractText(t, res)), &run); err != nil || run.RunID == "" {
		t.Fatal("missing run")
	}
	res, _, err = b.handleCollectRunResult(ctx, req, run)
	if err == nil && !res.IsError {
		t.Error("empty principal inherited owner")
	}
	b.ProjectID = "q"
	res, _, err = b.handleGetRunStatus(ctx, req, run)
	if err == nil && !res.IsError {
		t.Error("foreign project read run")
	}
	res, _, err = b.handleStartScheduledTask(ctx, req, task)
	if err == nil && !res.IsError {
		t.Error("foreign project recovered scheduled run")
	}
	res, _, err = b.handleConsultPeer(ctx, req, ConsultPeerArgs{Peer: "gpt", Model: "../x?y", Prompt: "ok"})
	if err == nil && (!res.IsError || !strings.Contains(extractText(t, res), "invalid consult")) {
		t.Error("unsafe model reached dispatch")
	}
}
