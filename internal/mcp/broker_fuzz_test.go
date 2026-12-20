package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/tjm8874/LeanRein/internal/config"
	"github.com/tjm8874/LeanRein/internal/policy"
	"github.com/tjm8874/LeanRein/internal/store"
)

// Exercise the actual ingress. Use an unregistered peer to stop accepted
// consultations locally, before any network I/O, and distinguish that error.
func TestMCPOracle221(t *testing.T) {
	ctx := context.WithValue(context.Background(), stdioPrincipal{}, "human:owner")
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, p := range []string{"p", "q"} {
		if err := st.BootstrapProject(ctx, store.BootstrapParams{ProjectID: p}); err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	b := Broker{ProjectID: "p", Store: st, Cfg: cfg}
	var buf bytes.Buffer
	var results []string
	record := func(input map[string]any, ok bool) {
		if err := json.NewEncoder(&buf).Encode(input); err != nil {
			t.Fatal(err)
		}
		results = append(results, strconv.FormatBool(ok))
	}
	names := []string{"", "run-1", "..", "../x?y", "a@b", "a#b", "a/b", "\\x", "x\x00", "a b", "x\t", "x\n", "a..b", "é", "model.v1", "a:b", strings.Repeat("a", 128), strings.Repeat("a", 129)}
	// Keep order satisfied so this matrix still isolates the #221 syntax decision.
	for _, id := range []string{"run-1", "model.v1", strings.Repeat("a", 128)} {
		if _, err := st.DB().Exec("INSERT INTO runs(run_id,session_id,requester_principal_id,billing_project_id,idempotency_key,request_sha256,profile_id,profile_version,tainted,taint_class,status,started_at) VALUES(?,'sess-p','human:owner','p',?,'hash','default',1,0,'none','queued',1)", id, id); err != nil {
			t.Fatal(err)
		}
	}
	for i, name := range names {
		for _, n := range []int{-1, 0, 1, 512, 32768, 32769, math.MaxInt} {
			for _, args := range []ConsultPeerArgs{{Model: name}, {RunID: name}} {
				args.Peer = "offline"
				args.MaxTokens = &n
				args.Prompt = "x"
				res, _, err := b.handleConsultPeer(ctx, nil, args)
				if err != nil || !res.IsError {
					t.Fatalf("unexpected peer response %v", err)
				}
				record(map[string]any{"kind": "consult", "model": args.Model, "peer": args.Peer, "run": args.RunID, "tokens": n}, !strings.Contains(extractText(t, res), "invalid consult"))
			}
		}
		for _, task := range []StartScheduledTaskArgs{{AutomationID: name, FireSlotKey: fmt.Sprint(i)}, {AutomationID: fmt.Sprintf("job%d", i), FireSlotKey: name}} {
			res, _, err := b.handleStartScheduledTask(ctx, nil, task)
			record(map[string]any{"kind": "schedule", "automation": task.AutomationID, "slot": task.FireSlotKey, "encoded": true, "bytes": 4, "depth": 0}, err == nil && !res.IsError)
		}
	}
	cases := []map[string]any{{"k": math.NaN()}, {"k": "[\"{}]"}}
	for _, n := range []int{65535, 65536, 65537} {
		cases = append(cases, map[string]any{"k": strings.Repeat("x", n-8)})
	}
	for _, depth := range []int{7, 8, 9, 20} {
		var value any = true
		for i := 1; i < depth; i++ {
			value = []any{value}
		}
		cases = append(cases, map[string]any{"k": value})
	}
	for i, v := range cases {
		task := StartScheduledTaskArgs{AutomationID: "night", FireSlotKey: fmt.Sprint(i), Params: v}
		raw, err := json.Marshal(v)
		depth := []int{0, 1, 1, 1, 1, 7, 8, 9, 20}[i]
		res, _, callErr := b.handleStartScheduledTask(ctx, nil, task)
		record(map[string]any{"kind": "schedule", "automation": "night", "slot": task.FireSlotKey, "bytes": len(raw), "depth": depth, "encoded": err == nil}, callErr == nil && !res.IsError)
	}
	var id string
	if err := st.DB().QueryRow("SELECT run_id FROM runs WHERE billing_project_id='p' LIMIT 1").Scan(&id); err != nil {
		t.Fatal(err)
	}
	for _, project := range []string{"p", "q"} {
		b.ProjectID = project
		for _, auth := range []string{"", "human:owner", "human:other"} {
			for _, caller := range []string{"", "human:owner", "human:other", "../bad"} {
				res, _, err := b.handleCollectRunResult(context.WithValue(ctx, stdioPrincipal{}, auth), nil, RunIDArgs{RunID: id, PrincipalID: caller})
				record(map[string]any{"kind": "collect", "caller": caller, "auth": auth, "project": project, "billing": "p", "active": auth == "human:owner"}, err == nil && !res.IsError)
			}
		}
	}
	const bin = "../../spec/.lake/build/bin/leanrein-oracle"
	if _, err := os.Stat(bin); os.IsNotExist(err) && os.Getenv("LEANREIN_REQUIRE_ORACLE") == "" {
		t.Skip("build Lean oracle for parity")
	}
	inputs := buf.String()
	cmd := exec.Command(bin, "mcp-batch")
	cmd.Stdin = &buf
	raw, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, raw)
	}
	out := strings.Fields(string(raw))
	if len(out) != len(results) {
		t.Fatal("mcp oracle count", len(out), len(results))
	}
	for i, v := range results {
		if v != out[i] {
			t.Fatalf("Go %s Lean %s on %s", v, out[i], strings.Split(inputs, "\n")[i])
		}
	}
	t.Logf("%d MCP handler decisions matched the Lean oracle", len(out))
}

func FuzzMCPIdentifiers(f *testing.F) {
	for _, s := range []string{"gpt", "..", "a@b", "/x", "x\x00", "qwen-4.0"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if validName(s, "") && (s == "" || strings.ContainsAny(s, "/\\@?# \n\r\t\x00") || strings.Contains(s, "..") || len(s) > policy.MCPMaxName) {
			t.Fatalf("invalid identifier accepted %q", s)
		}
	})
}
