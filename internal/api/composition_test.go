package api

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/tjm8874/LeanRein/internal/capability"
	"github.com/tjm8874/LeanRein/internal/session"
)

// The companion Store tests cover persisted masks, balances and WAL histories.
// TestSOP234 exercises LeanRein.ProtocolComposition.facts_roundtrip
// and LeanRein.ProtocolComposition.mask_roundtrip.
// TestUsage236 checks LeanRein.RelationalSqlSpec.amount_exact.
// TestIsolation235 and Gate 3 replay LeanRein.Isolation.strict_order,
// LeanRein.Isolation.checker_exact, LeanRein.Isolation.lost_update
// and LeanRein.Isolation.write_skew through isolation-batch.

// LeanRein.ProtocolComposition.guard_exact
// LeanRein.ProtocolComposition.revoked_reads
// LeanRein.ProtocolComposition.taint_blocks
// LeanRein.ProtocolComposition.single_use
// LeanRein.ProtocolComposition.distinct_bindings
// LeanRein.ProtocolComposition.monotone
// LeanRein.ProtocolComposition.detached_replay
// Gate 3 separately checks LeanRein.Isolation.snapshot_skew
// and LeanRein.Isolation.serial_snapshot_order with two WAL connections.
func TestComposition232(t *testing.T) {
	const bin = "../../spec/.lake/build/bin/leanrein-oracle"
	if _, err := os.Stat(bin); os.IsNotExist(err) && os.Getenv("LEANREIN_REQUIRE_ORACLE") == "" {
		t.Skip("build Lean oracle for parity")
	}
	var traces []string
	for mask := 0; mask < 4; mask++ {
		steps := "collect,resume,delegate,"
		if mask&1 != 0 {
			steps += "consult,delegate,lower,delegate,consult,"
		}
		if mask&2 != 0 {
			steps += "spend,replay,"
		}
		if mask&1 == 0 {
			steps += "schedule,schedule,changed,create,"
		} else {
			steps += "create,create,schedule,"
		}
		traces = append(traces, steps+"restrict,spend,revoke,collect,resume,schedule", steps+"revoke,collect,resume,restrict,spend")
	}
	actions := []string{"schedule", "changed", "create"}
	for _, a := range actions {
		for _, b := range actions {
			for _, c := range actions {
				traces = append(traces, strings.Join([]string{a, b, c}, ","))
			}
		}
	}
	for _, first := range actions[:2] {
		for _, intervention := range []string{"keep", "delete", "rollback"} {
			for _, next := range actions {
				traces = append(traces, first+","+intervention+","+next)
			}
		}
	}
	cmd := exec.Command(bin, "compose-trace-batch")
	cmd.Stdin = strings.NewReader(strings.Join(traces, "\n") + "\n")
	raw, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Fields(string(raw))
	if len(lines) != len(traces) {
		t.Fatal("missing oracle rows")
	}
	buckets := map[int]bool{}
	var audits, reports []string
	check := func(plan string, rows []string, expected string) {
		audits = append(audits, plan+"|"+strings.Join(rows, ","))
		reports = append(reports, expected)
	}
	count := 0
	for i, trace := range traces {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			steps, want := strings.Split(trace, ","), strings.Split(lines[i], ",")
			if len(steps) != len(want) {
				t.Fatal("missing oracle step")
			}
			run := compositionRig(t, i%2 != 0)
			var evidence []string
			for j, action := range steps {
				ok, fp, first := run(action, j)
				accept := 0
				if ok {
					accept = 1
				}
				got := fmt.Sprintf("%d:%d:%s", accept, fp, first)
				evidence = append(evidence, got)
				if got != want[j] {
					t.Fatalf("COMPOSE_MISMATCH %s step %d %s: Go=%s Lean=%s", trace, j, action, got, want[j])
				}
				buckets[fp&15] = true
				count++
			}
			check(trace, evidence, "-:downstream=0:uncontracted=0")
			for j, row := range evidence {
				evidence[j] = "0" + row[1:]
				if row[0] == '0' {
					evidence[j] = "1" + row[1:]
				}
				check(trace, evidence, fmt.Sprintf("violation:%d:downstream=0:uncontracted=0", j+1))
				evidence[j] = row
			}
		})
	}
	check("changed,changed,create", []string{"1:38:true", "1:38:false", "1:22:-"}, "violation:2:downstream=1:uncontracted=0")
	check("changed,changed", []string{"1:38:true", "?"}, "missing:2:downstream=0:uncontracted=0")
	check("changed,other,unknown", nil, "uncontracted:2")
	audit := exec.Command(bin, "audit-trace-batch")
	audit.Stdin = strings.NewReader(strings.Join(audits, "\n") + "\n")
	out, err := audit.Output()
	if err != nil || string(out) != strings.Join(reports, "\n")+"\n" {
		t.Fatalf("workflow audit failed: %v %s", err, out)
	}
	if len(buckets) != 16 {
		t.Fatalf("incomplete buckets: %v", buckets)
	}
	t.Logf("%d cross-protocol steps, %d/16 state buckets", count, len(buckets))
}

// LeanRein.ProtocolComposition.rest_replay
// Gate 3 independently checks LeanRein.RelationalSqlSpec.Derivation.exact_closure.
func TestReplay239(t *testing.T) {
	const bin = "../../spec/.lake/build/bin/leanrein-oracle"
	if _, err := os.Stat(bin); os.IsNotExist(err) && os.Getenv("LEANREIN_REQUIRE_ORACLE") == "" {
		t.Skip("build Lean oracle for parity")
	}
	var traces []string
	mcp := []string{"schedule", "changed"}
	for _, a := range mcp {
		for _, op := range []string{"keep", "delete", "rollback"} {
			for _, id := range []string{"reuse", "create"} {
				for _, b := range mcp {
					traces = append(traces, strings.Join([]string{a, op, id, b}, ","))
				}
			}
		}
	}
	rest := []string{"create", "external", "otherPrompt", "otherExternal"}
	for _, a := range rest {
		for _, b := range rest {
			for _, c := range append(rest, mcp...) {
				traces = append(traces, a+","+b+","+c)
			}
		}
	}
	for _, a := range []string{"create", "pinned", "external"} {
		for _, b := range []string{"create", "pinned", "external", "otherPrompt", "otherPinned", "otherExternal"} {
			traces = append(traces, a+",legacy,"+b, a+","+b)
		}
	}
	cmd := exec.Command(bin, "compose-trace-batch")
	cmd.Stdin = strings.NewReader(strings.Join(traces, "\n") + "\n")
	output, err := cmd.Output()
	rows := strings.Fields(string(output))
	if err != nil || len(rows) != len(traces) || len(rows) != 156 {
		t.Fatal(err, len(rows))
	}
	for i, plan := range traces {
		t.Run(plan, func(t *testing.T) {
			run := compositionRig(t, false)
			var got []string
			for j, action := range strings.Split(plan, ",") {
				ok, fp, first := run(action, j)
				accept := 0
				if ok {
					accept = 1
				}
				got = append(got, fmt.Sprintf("%d:%d:%s", accept, fp, first))
			}
			if strings.Join(got, ",") != rows[i] {
				t.Fatal("REST_REPLAY", got, rows[i])
			}
		})
	}
}

func compositionRig(t *testing.T, demote bool) func(string, int) (bool, int, string) {
	ctx := context.Background()
	r := newAPITestRig(t)
	d := issueDB{t, r}
	d.must("INSERT INTO principals VALUES ('human:trace','human','trace',NULL,'loopback',1);INSERT INTO project_members(project_id,principal_id,role,joined_at) VALUES('default','human:trace','member',1)")
	d.must("INSERT INTO owner_playbooks(playbook_id,project_id,owner_principal_id,trigger_phrase,action_template_json,max_risk_score_bps,require_biometric,enabled,created_at) VALUES ('pb','default','human:owner','go','{}',5000,1,1,1000)")
	d.must(strings.Replace(simple205, "'hash'", "?", 1), "once", nil, "manual", fmt.Sprintf("%x", sha256.Sum256([]byte("{}"))), "pending")
	d.must("UPDATE approvals SET status='approved',decided_by_principal='human:owner',decided_at=1,auth_assurance='session_token' WHERE approval_id='once'")
	const path = "/api/v1/sessions/sess-default/"
	if c, _, _ := r.callJSON("POST", path+"runs", map[string]any{"run_id": "tracked", "prompt": "clean"}, nil); c != 202 {
		t.Fatal(c)
	}
	if _, _, err := session.AppendEvent(ctx, r.st, "default", "sess-default", "", "user_msg", "private-frame", "owner", 1); err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"model":"local","choices":[{"message":{"role":"assistant","content":"advice"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`)
	}))
	t.Cleanup(upstream.Close)
	peer := r.srv.Broker.Peers["local-qwen4"]
	peer.Endpoint.BaseURL = upstream.URL + "/v1"
	r.srv.Broker.Peers["local-qwen4"] = peer
	r.srv.Broker.Client = capability.NewClient(time.Second, 3*time.Second)
	token := r.srv.EnsureAuth().IssueSessionToken("human:trace", 120)
	cli := sdk.NewClient(&sdk.Implementation{Name: "composition", Version: "1"}, nil)
	mc, err := cli.Connect(ctx, &sdk.StreamableClientTransport{Endpoint: r.ts.URL + "/api/v1/mcp", DisableStandaloneSSE: true, HTTPClient: &http.Client{Transport: mcpAuthTransport{token}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mc.Close() })
	var reply struct {
		Run    string `json:"run_id"`
		Digest string `json:"params_sha256"`
	}
	tool := func(name string, args map[string]any) bool {
		res, err := mc.CallTool(ctx, &sdk.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		if res.IsError {
			t.Logf("%s denied: %v", name, res.Content[0].(*sdk.TextContent).Text)
		} else if name == "start_scheduled_task" {
			reply.Run, reply.Digest = "", ""
			if err := json.Unmarshal([]byte(res.Content[0].(*sdk.TextContent).Text), &reply); err != nil {
				t.Fatal(err)
			}
		}
		return !res.IsError
	}
	// Approval consumption is not an MCP capability. A stale REST credential
	// must not become an accepted scheduler parameter at either end of a trace.
	probe := func() {
		res, err := mc.CallTool(ctx, &sdk.CallToolParams{Name: "start_scheduled_task", Arguments: map[string]any{"automation_id": "unexpected", "fire_slot_key": "slot", "approval_id": "once"}})
		if err == nil && !res.IsError {
			t.Fatal("MCP accepted an approval argument")
		}
		var n int
		if err := r.st.DB().QueryRow("SELECT count(*) FROM automation_fires WHERE automation_id='unexpected'").Scan(&n); err != nil || n != 0 {
			t.Fatal("unexpected MCP dispatch", err)
		}
	}
	probe()
	type fire struct {
		run, audit, digest string
		at                 int64
	}
	var previous fire
	var restID, restSHA, restClass string
	return func(action string, j int) (bool, int, string) {
		t.Helper()
		var ok bool
		rest := func(method, url string, body map[string]any) bool {
			c, obj, _ := r.callJSON(method, url, body, nil)
			if c == 409 {
				t.Logf("%s rejected: %v", action, obj)
				return false
			}
			if c < 200 || c >= 300 {
				t.Fatalf("%s unexpected %d: %v", action, c, obj)
			}
			return true
		}
		switch action {
		case "keep":
			ok = true
		case "delete", "rollback":
			tx, err := r.st.DB().Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			res, err := tx.Exec("DELETE FROM runs WHERE run_id=? AND idempotency_key='job:slot'", previous.run)
			if err != nil {
				t.Fatal(err)
			}
			if n, err := res.RowsAffected(); err != nil || n != 1 {
				t.Fatal("COMPOSE_MISMATCH deletion", n, err)
			}
			var n int
			if err := tx.QueryRow("SELECT count(*) FROM automation_fires WHERE run_id IS NULL AND run_id_audit=? AND params_sha256=?", previous.audit, previous.digest).Scan(&n); err != nil || n != 1 {
				t.Fatal("COMPOSE_MISMATCH detached fire", err)
			}
			if action == "delete" {
				err = tx.Commit()
				previous.run = ""
			} else {
				err = tx.Rollback()
			}
			if err != nil {
				t.Fatal(err)
			}
			ok = true
		case "delegate":
			ok = rest("POST", "/api/v1/approvals/delegated", map[string]any{"mode": "playbook", "playbook_id": "pb", "run_id": "tracked", "action_scope": "tool_call"})
		case "consult":
			ok = tool("consult_peer", map[string]any{"peer": "local-qwen4", "run_id": "tracked", "prompt": "test"})
		case "lower":
			ok = rest("POST", "/api/v1/runs/tracked/taint", map[string]any{"taint_class": "none", "force_raw_db": true})
		case "collect":
			ok = tool("collect_run_result", map[string]any{"run_id": "tracked", "principal_id": "human:trace"})
		case "resume":
			req, err := http.NewRequest("GET", r.ts.URL+path+"stream", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Last-Event-ID", "0")
			res, err := r.client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			data, err := io.ReadAll(res.Body)
			if err != nil {
				t.Fatal(err)
			}
			ok = res.StatusCode == 200
			if (!ok && res.StatusCode != 403) || strings.Contains(string(data), "private-frame") != ok {
				t.Fatalf("COMPOSE_MISMATCH SSE %d: %s", res.StatusCode, data)
			}
		case "spend", "replay":
			probe()
			ok = rest("POST", "/api/v1/outbox/peer-dispatch", map[string]any{"effect_id": fmt.Sprintf("e%d", j), "connector_id": "openrouter-grok", "target_peer": "agent:or-grok", "payload_json": "{}", "approval_id": "once"})
		case "schedule", "changed":
			ok = tool("start_scheduled_task", map[string]any{"automation_id": "job", "fire_slot_key": "slot", "params": map[string]any{"changed": action == "changed"}})
		case "legacy":
			restSHA = fmt.Sprintf("%x", sha256.Sum256([]byte("rest")))
			d.must("UPDATE runs SET request_sha256=? WHERE run_id=?", restSHA, restID)
			ok = true
		case "create", "reuse", "pinned", "external", "otherPrompt", "otherPinned", "otherExternal":
			prompt, cls := "rest", "none"
			if strings.HasPrefix(action, "other") {
				prompt = "rest-2"
			}
			switch action {
			case "pinned", "otherPinned":
				cls = "repo_pinned"
			case "external", "otherExternal":
				cls = "external"
			}
			body := map[string]any{"idempotency_key": "job:slot", "prompt": prompt}
			if cls != "none" {
				body["taint_class"] = cls
			}
			if action == "reuse" {
				body["run_id"] = previous.audit
			}
			c, obj, _ := r.callJSON("POST", path+"runs", body, nil)
			if c != 202 && c != 409 {
				t.Fatal(c, obj)
			}
			ok = c == 202
			if ok {
				if restID != "" {
					if obj["run_id"] != restID || obj["deduplicated"] != true {
						t.Fatal("REST_REPLAY wrong duplicate", obj)
					}
				} else {
					restID, _ = obj["run_id"].(string)
					if restID == "" || (previous.audit != "" && (restID == previous.audit) != (action == "reuse")) {
						t.Fatal("REST_REPLAY wrong ID", obj)
					}
					restSHA = fmt.Sprintf("%x", sha256.Sum256([]byte("v2|"+prompt+"|"+cls)))
					restClass = cls
				}
			}
		case "revoke":
			if demote {
				d.must("UPDATE project_members SET role='viewer' WHERE principal_id='human:trace'")
			} else {
				d.must("UPDATE project_members SET revoked_at=1,role='revoked' WHERE principal_id='human:trace'")
			}
			ok = true
		case "restrict":
			ok = rest("PUT", "/api/v1/projects/default/egress", map[string]any{"inference_egress": "loopback_only", "channel_connector_egress": "none"})
		default:
			t.Fatal(action)
		}
		var fp, keys, spent int
		err := r.st.DB().QueryRow(`SELECT
  (SELECT taint_class='external' FROM runs WHERE run_id='tracked')+
  2*(SELECT revoked_at IS NULL AND role='member' FROM project_members WHERE principal_id='human:trace' AND project_id='default')+
  4*(SELECT inference_egress='cloud_allowed' FROM projects WHERE id='default')+
  8*(SELECT consumed_by_effect_id IS NOT NULL FROM approvals WHERE approval_id='once')+
  COALESCE((SELECT SUM(CASE WHEN automation_id IS NULL THEN 16 ELSE 32 END) FROM runs WHERE idempotency_key='job:slot'),0),
  (SELECT count(*) FROM runs WHERE idempotency_key='job:slot'),
  (SELECT count(*) FROM external_effects WHERE approval_id='once')`).Scan(&fp, &keys, &spent)
		if err != nil || keys > 1 || spent != (fp>>3)&1 {
			t.Fatalf("COMPOSE_MISMATCH key count %d effects %d state %d: %v", keys, spent, fp, err)
		}
		if restID != "" {
			var hash, cls string
			if err := r.st.DB().QueryRow("SELECT request_sha256,taint_class FROM runs WHERE run_id=? AND automation_id IS NULL AND idempotency_key='job:slot'", restID).Scan(&hash, &cls); err != nil || hash != restSHA || cls != restClass {
				t.Fatal("REST_REPLAY stored request changed", err, cls, restClass)
			}
		}
		var current fire
		first := "-"
		detached := previous.audit != "" && previous.run == ""
		wantFires := fp >> 5
		if detached {
			wantFires++
		}
		var fires int
		if err := r.st.DB().QueryRow("SELECT count(*) FROM automation_fires").Scan(&fires); err != nil || fires != wantFires || fires > 1 {
			t.Fatalf("COMPOSE_MISMATCH fires %d state %d: %v", fires, fp, err)
		}
		if fires == 1 {
			err := r.st.DB().QueryRow(`SELECT COALESCE(f.run_id,''),f.run_id_audit,f.params_sha256,f.fired_at
				FROM automation_fires f LEFT JOIN runs r ON r.run_id=f.run_id
				AND r.automation_id=f.automation_id AND r.request_sha256=f.params_sha256
				WHERE f.automation_id='job' AND f.fire_slot_key='slot' AND (f.run_id IS NULL OR r.idempotency_key='job:slot')`).
				Scan(&current.run, &current.audit, &current.digest, &current.at)
			if err != nil || current.audit == "" || (!detached && current.run != current.audit) {
				t.Fatalf("COMPOSE_MISMATCH inconsistent fire: %v %v", current, err)
			}
			if detached && restID != "" {
				var live, historical int
				err := r.st.DB().QueryRow(`SELECT count(l.run_id),count(a.run_id) FROM automation_fires f
      LEFT JOIN runs l ON l.run_id=f.run_id
      LEFT JOIN runs a ON a.run_id=f.run_id_audit AND a.automation_id IS NULL AND a.request_sha256!=f.params_sha256`).Scan(&live, &historical)
				if err != nil || live != 0 || (historical == 1) != (restID == current.audit) {
					t.Fatal("AUDIT_ALIAS", err, live, historical)
				}
			}
			for _, v := range []string{"false", "true"} {
				if fmt.Sprintf("%x", sha256.Sum256([]byte(`{"changed":`+v+`}`))) == current.digest {
					first = v
				}
			}
			if first == "-" {
				t.Fatal("COMPOSE_MISMATCH unknown params digest")
			}
		}
		if ok && (action == "schedule" || action == "changed") && (fires != 1 || reply.Run != current.audit || reply.Digest != current.digest) {
			t.Fatal("COMPOSE_MISMATCH reply disagrees with fire", reply, current)
		}
		if (!ok || previous != (fire{})) && current != previous {
			t.Fatal("COMPOSE_MISMATCH fire changed on rejection or replay")
		}
		previous = current
		return ok, fp, first
	}
}
