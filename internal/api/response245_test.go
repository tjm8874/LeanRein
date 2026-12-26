package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tjm8874/LeanRein/internal/capability"
)

func TestResponse245(t *testing.T) {
	const complete = `{"model":"local","choices":[{"message":{"role":"assistant","content":"answer"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`
	padded := complete + strings.Repeat(" ", (8<<20)-len(complete))
	for _, tc := range []struct {
		name    string
		dialect capability.Dialect
		body    string
		reject  bool
	}{
		{"filtered", "", `{"choices":[{"finish_reason":"content_filter","message":{"role":"assistant","content":null}}]}`, true},
		{"safety", capability.DialectGoogleGenAI, `{"candidates":[{"finishReason":"SAFETY"}]}`, true},
		{"refusal", capability.DialectAnthropicMessages, `{"content":[],"stop_reason":"refusal"}`, true},
		{"length", "", strings.Replace(complete, "stop", "length", 1), true},
		{"limit", "", padded, false},
		{"oversize", "", padded + "x", true},
		{"anthropic", capability.DialectAnthropicMessages, `{"content":[{"type":"text","text":"answer"}],"stop_reason":"max_tokens"}`, true},
		{"anthropicDone", capability.DialectAnthropicMessages, `{"content":[{"type":"text","text":"answer"}],"stop_reason":"end_turn"}`, false},
		{"google", capability.DialectGoogleGenAI, `{"candidates":[{"content":{"parts":[{"text":"answer"}]},"finishReason":"MAX_TOKENS"}]}`, true},
		{"googleDone", capability.DialectGoogleGenAI, `{"candidates":[{"content":{"parts":[{"text":"answer"}]},"finishReason":"STOP"}]}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newAPITestRig(t)
			if c, _, _ := r.callJSON("POST", "/api/v1/sessions/sess-default/runs", map[string]any{"run_id": "tracked", "prompt": "clean"}, nil); c != 202 {
				t.Fatal(c)
			}
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, tc.body) }))
			defer upstream.Close()
			peer := r.srv.Broker.Peers["local-qwen4"]
			peer.Endpoint.BaseURL = upstream.URL + "/v1"
			peer.Endpoint.Dialect = tc.dialect
			peer.ReserveMicroUSD = 100
			r.srv.Broker.Peers["local-qwen4"] = peer
			r.srv.Broker.Client = capability.NewClient(time.Second, 5*time.Second)
			token := r.srv.EnsureAuth().IssueSessionToken("human:owner", 120)
			ctx := context.Background()
			cli := sdk.NewClient(&sdk.Implementation{Name: "response", Version: "1"}, nil)
			mc, err := cli.Connect(ctx, &sdk.StreamableClientTransport{Endpoint: r.ts.URL + "/api/v1/mcp", DisableStandaloneSSE: true, HTTPClient: &http.Client{Transport: mcpAuthTransport{token}}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer mc.Close()
			res, err := mc.CallTool(ctx, &sdk.CallToolParams{Name: "consult_peer", Arguments: map[string]any{"peer": "local-qwen4", "run_id": "tracked", "prompt": "test"}})
			if err != nil {
				t.Fatal(err)
			}
			var status, state string
			var settled int
			if err := r.st.DB().QueryRow("SELECT status,state,settled_micro_usd FROM external_effects CROSS JOIN usage_ledger WHERE usage_ledger.run_id='tracked' AND external_effects.run_id='tracked'").Scan(&status, &state, &settled); err != nil {
				t.Fatal(err, res.Content)
			}
			body := res.Content[0].(*sdk.TextContent).Text
			if tc.reject {
				if !res.IsError || status != "dispatched_unknown" || state != "settled_uncancelable_unknown" || settled != 100 {
					t.Fatalf("PARTIAL_COMMIT %s %s %d %s", status, state, settled, body)
				}
				var failure struct {
					Code  string
					Retry *bool
				}
				if json.Unmarshal([]byte(body), &failure) != nil || failure.Code != "incomplete_peer_response" || failure.Retry == nil || *failure.Retry {
					t.Fatal(body)
				}
			} else if res.IsError || status != "confirmed" || state != "settled" {
				t.Fatal(body, status, state)
			}
		})
	}
}
