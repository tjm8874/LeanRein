package capability

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// #83, #87, #98, #113: preserve provider-specific tool call data and numbers
// outside the exact range of float64, through both parse and serialization.
func TestReplayToolHistory(t *testing.T) {
	const args = `{"id":9007199254740993}`
	for _, tc := range []struct {
		dialect Dialect
		reply   string
		fields  []string
	}{
		{DialectAnthropicMessages, `{"content":[{"type":"tool_use","id":"a1","name":"lookup","input":` + args + `}]}`, []string{`"tool_use"`, `"tool_result"`, `"tool_use_id":"a1"`}},
		{DialectGoogleGenAI, `{"candidates":[{"content":{"parts":[{"functionCall":{"name":"lookup","args":` + args + `},"thoughtSignature":"fixture"}]}}]}`, []string{`"functionCall"`, `"functionResponse"`, `"thoughtSignature":"fixture"`}},
	} {
		t.Run(string(tc.dialect), func(t *testing.T) {
			bodies := make(chan string, 2)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
				}
				bodies <- string(b)
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, tc.reply)
			}))
			defer srv.Close()
			c := NewClient(time.Second, 3*time.Second)
			ep := Endpoint{BaseURL: srv.URL, Dialect: tc.dialect, TrustZone: "loopback", DefaultModel: "fixture"}
			req := ChatRequest{Messages: []Message{{Role: "user", Content: "find"}}}
			first, err := c.Chat(context.Background(), ep, req)
			if err != nil || len(first.ToolCalls) != 1 || first.ToolCalls[0].CanonicalArgsJSON != args {
				t.Fatalf("%v %#v", err, first.ToolCalls)
			}
			<-bodies
			req.Messages = append(req.Messages, Message{Role: "assistant", ToolCalls: first.ToolCalls}, Message{Role: "tool", ToolName: "lookup", ToolCallID: first.ToolCalls[0].ID, Content: "found"})
			if _, err = c.Chat(context.Background(), ep, req); err != nil {
				t.Fatal(err)
			}
			body := <-bodies
			for _, want := range append(tc.fields, args, "found") {
				if !strings.Contains(body, want) {
					t.Fatalf("missing %s from %s", want, body)
				}
			}
		})
	}
}
