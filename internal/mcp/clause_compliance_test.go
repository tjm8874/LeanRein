package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tjm8874/LeanRein/internal/config"
	"github.com/tjm8874/LeanRein/internal/store"
)

// Exercise the SDK's raw arguments before schema validation or Go decoding.
func TestArguments260(t *testing.T) {
	ctx := t.Context()
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.BootstrapProject(ctx, store.BootstrapParams{ProjectID: "default"}); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	b := &Broker{Store: s, ProjectID: "default", Cfg: cfg}
	server, client := sdkmcp.NewInMemoryTransports()
	ss, err := b.NewServer().Connect(context.WithValue(ctx, stdioPrincipal{}, "human:owner"), server, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()
	c := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test", Version: "1"}, nil)
	cs, err := c.Connect(ctx, client, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	for _, tc := range []struct {
		tool, raw string
		valid     bool
	}{
		{"list_models_and_quota", "{}", true},
		{"list_models_and_quota", `{"extra":1}`, false},
		{"get_run_status", `{"run_id":"x","run_id":"y"}`, false},
		{"get_run_status", `{"run_id":"x","run_\u0069d":"y"}`, false},
		{"start_scheduled_task", `{"automation_id":"test","fire_slot_key":"x","params":{"v":1,"v":2}}`, false},
		{"list_models_and_quota", "{}", true},
	} {
		res, err := cs.CallTool(ctx, &sdkmcp.CallToolParams{Name: tc.tool, Arguments: json.RawMessage(tc.raw)})
		if tc.valid && (err != nil || res.IsError) {
			t.Fatal(tc, err, res)
		}
		if tc.valid {
			continue
		}
		if tc.tool == "list_models_and_quota" {
			if err != nil || !res.IsError || !strings.Contains(extractText(t, res), "unexpected additional properties") {
				t.Fatal(tc, err, res)
			}
		} else if err == nil || !strings.Contains(err.Error(), "invalid or duplicate JSON tool arguments") {
			t.Errorf("expected argument rejection before handler: %s (%v)", tc.raw, err)
		}
	}
}
