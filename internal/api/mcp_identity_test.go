package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tjm8874/LeanRein/internal/session"
)

type mcpAuthTransport struct{ token string }

func (a mcpAuthTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+a.token)
	r.Header.Set("Origin", "http://"+r.URL.Host)
	return http.DefaultTransport.RoundTrip(r)
}

// LeanRein.Bridge.CanConsultMCP_refines
// LeanRein.Bridge.CanScheduleMCP_refines
// LeanRein.Bridge.CanCollectMCP_refines
// LeanRein.McpBoundary.scope_sound
// LeanRein.McpBoundary.counterexamples
// LeanRein.McpBoundary.bounded
func TestAuthenticatedMCP221(t *testing.T) {
	r := newAPITestRig(t)
	ctx := context.Background()
	connect := func(token string) *sdk.ClientSession {
		cli := sdk.NewClient(&sdk.Implementation{Name: "test", Version: "1"}, nil)
		sess, err := cli.Connect(ctx, &sdk.StreamableClientTransport{Endpoint: r.ts.URL + "/api/v1/mcp", DisableStandaloneSSE: true, HTTPClient: &http.Client{Transport: mcpAuthTransport{token}}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { sess.Close() })
		return sess
	}
	owner := connect(r.adminToken)
	call := func(s *sdk.ClientSession, name string, args map[string]any, deny bool) string {
		t.Helper()
		res, err := s.CallTool(ctx, &sdk.CallToolParams{Name: name, Arguments: args})
		if err != nil || res.IsError != deny {
			t.Fatalf("%s want denial=%v got %+v err=%v", name, deny, res, err)
		}
		return res.Content[0].(*sdk.TextContent).Text
	}
	task := map[string]any{"automation_id": "nightly", "fire_slot_key": "2026-12-01T08:30:00+09:00", "params": map[string]any{"a": 1, "b": 2}}
	body := call(owner, "start_scheduled_task", task, false)
	task["params"] = map[string]any{"b": 2, "a": 1}
	if body != call(owner, "start_scheduled_task", task, false) {
		t.Fatal("parameter order changed run")
	}
	var run struct {
		ID string `json:"run_id"`
	}
	if json.Unmarshal([]byte(body), &run) != nil || run.ID == "" {
		t.Fatal(body)
	}
	args := map[string]any{"run_id": run.ID}
	call(owner, "get_run_status", args, false)
	call(owner, "collect_run_result", args, true)
	args["principal_id"] = "human:owner"
	call(owner, "collect_run_result", args, false)
	other := connect(r.srv.EnsureAuth().IssueSessionToken("human:other", 120))
	call(other, "collect_run_result", args, true)
	call(owner, "consult_peer", map[string]any{"peer": "gpt", "model": "../x?y", "prompt": "x"}, true)
	call(owner, "consult_peer", map[string]any{"peer": "gpt", "max_tokens": 0, "prompt": "x"}, true)
}

// LeanRein.Bridge.ValidSnapshotEvent_refines
func TestShareSource220(t *testing.T) {
	r := newAPITestRig(t)
	ctx := context.Background()
	n, _, err := session.AppendEvent(ctx, r.st, "default", "sess-default", "", "user_msg", "text", "owner", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err = session.ForkSession(ctx, r.st, "sess-default", "child", "title", n); err != nil {
		t.Fatal(err)
	}
	// Isolate the Go guard. The pre-fix implementation relies on SQLite here.
	if _, err = r.st.DB().Exec("DROP TRIGGER topic_share_item_bounds_ins"); err != nil {
		t.Fatal(err)
	}
	if err = session.CreateFrozenShare(ctx, r.st, "x", "default", "child", "sess-default", "human:owner", n, []int64{n}); err == nil {
		t.Fatal("inherited event is not owned by child")
	}
}
