package api

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestIssue163PreviewBoundaries(t *testing.T) {
	r := newAPITestRig(t)
	const path = "/api/v1/sessions/sess-default/events"
	post := func(body string) (int, map[string]any) {
		c, v, _ := r.callJSON("POST", path, map[string]any{"kind": "tool_result", "text": body}, nil)
		return c, v
	}
	for _, body := range []string{strings.Repeat("あ", 1500), "a" + strings.Repeat("é", 2300) + "z", "x" + strings.Repeat("🚚", 1200) + "z", strings.Repeat("é", 2048), strings.Repeat("x", 4097)} {
		c, v := post(body)
		if c != 201 {
			t.Fatal(c, v)
		}
		var preview, parts string
		if err := r.st.DB().QueryRow("SELECT text_content,parts_json FROM events WHERE event_id=?", v["event_id"]).Scan(&preview, &parts); err != nil {
			t.Fatal(err)
		}
		var parsed []map[string]string
		if !utf8.ValidString(preview) || json.Unmarshal([]byte(parts), &parsed) != nil || len(parsed) != 1 || parsed[0]["fallback_text"] != preview {
			t.Fatal("invalid DB preview")
		}
		id := v["artifact_id"].(string)
		if len(body) == 4096 {
			if preview != body || id != "" {
				t.Fatal("inline boundary")
			}
			continue
		}
		left, right, _ := strings.Cut(preview, "\n... [spilled ")
		_, right, ok := strings.Cut(right, "] ...\n")
		if !ok || len(left) < 1021 || len(left) > 1024 || len(right) < 1021 || len(right) > 1024 || !strings.HasPrefix(body, left) || !strings.HasSuffix(body, right) {
			t.Fatal("broken boundaries")
		}
		code, out, _ := r.callJSON("GET", "/api/v1/artifacts/"+id, nil, nil)
		if code != 200 || out["text"] != body || out["sha256"] != fmt.Sprintf("%x", sha256.Sum256([]byte(body))) {
			t.Fatal("artifact mismatch")
		}
		var n int
		if err := r.st.DB().QueryRow("SELECT byte_size FROM artifacts WHERE artifact_id=?", id).Scan(&n); err != nil || n != len(body) {
			t.Fatal(n, err)
		}
		_, hist, _ := r.callJSON("GET", path, nil, nil)
		events := hist["events"].([]any)
		if events[len(events)-1].(map[string]any)["text_content"] != preview {
			t.Fatal("history mismatch")
		}
	}
	dir := filepath.Join(filepath.Dir(r.st.DBPath()), "overflow")
	before, _ := os.ReadDir(dir)
	if _, err := r.st.DB().Exec("CREATE TRIGGER abort_append BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT,'test'); END"); err != nil {
		t.Fatal(err)
	}
	code, _ := post(strings.Repeat("あ", 1500))
	after, err := os.ReadDir(dir)
	if err != nil || code != 409 || len(after) != len(before) {
		t.Fatal("orphaned file", code, err)
	}
}

func TestIssue165PlainRead(t *testing.T) {
	r := newAPITestRig(t)
	const path = "/api/v1/tools/hash-read"
	read := func(name string) (int, map[string]any) {
		c, v, _ := r.callJSON("POST", path, map[string]any{"path": name, "plain_text": true}, nil)
		return c, v
	}
	for _, body := range []string{"", strings.Repeat("a\n", 199) + "a", strings.Repeat("b\n", 200), strings.Repeat("a\n", 9999) + "a", strings.Repeat("é", 256<<10), strings.Repeat("a", 512<<10) + "b", "\xff"} {
		if err := os.WriteFile(filepath.Join(r.wsDir, "a.txt"), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		c, v := read("a.txt")
		if len(body) > 512<<10 || !utf8.ValidString(body) {
			if c != 422 || v["content"] != nil {
				t.Fatal("must reject", c)
			}
			continue
		}
		if c != 200 || v["content"] != body || v["file_sha256"] != fmt.Sprintf("%x", sha256.Sum256([]byte(body))) || v["total_lines"] != float64(strings.Count(body, "\n")+1) {
			t.Fatal("plain read failed", c, len(body))
		}
	}
	if c, v := read("missing.txt"); c != 404 || v["code"] != "file_missing" {
		t.Fatal(c, v)
	}
	for _, name := range []string{".env", "../a.txt"} {
		if c, v := read(name); c != 403 || v["code"] != nil {
			t.Fatal(c, v)
		}
	}
	r.srv.WorkspaceRoot = filepath.Join(r.wsDir, "gone")
	if c, v := read("a.txt"); c != 500 || v["code"] != nil {
		t.Fatal("workspace failure", c, v)
	}
}

// LeanRein.Bridge.isValidPeerConnectorSpec_refines
// LeanRein.Policy.IsValidPeerConnectorSpec.correct
// LeanRein.Bridge.canPreparePeerDispatchEgress_refines
// LeanRein.Policy.CanPreparePeerDispatchEgress.correct
// LeanRein.Policy.peer_cloud_both_axes
// LeanRein.Policy.peer_disabled_denied
// LeanRein.Policy.peer_acp_requires_owner
// LeanRein.Bridge.canUpdatePeerDispatchEgress_refines
// LeanRein.Policy.CanUpdatePeerDispatchEgress.correct
// LeanRein.Policy.peer_update_preserves_binding
// LeanRein.Policy.peer_settlement_after_revocation
func TestIssue162PeerBoundary(t *testing.T) {
	r := newAPITestRig(t)
	post := func(path string, body map[string]any, want int) {
		t.Helper()
		code, v, _ := r.callJSON("POST", "/api/v1/"+path, body, nil)
		if code != want {
			t.Fatal(path, code, v)
		}
	}
	post("peer-connectors", map[string]any{"connector_id": "bad", "transport": "vendor_api", "auth_kind": "api_key", "trust_zone": "loopback"}, 409)
	post("peer-connectors", map[string]any{"connector_id": "off", "transport": "local", "auth_kind": "none_loopback", "trust_zone": "loopback", "enabled": 0}, 201)
	post("peer-connectors", map[string]any{"connector_id": "acp", "transport": "official_harness_acp", "auth_kind": "vendor_cli_login", "trust_zone": "external_cloud", "owner_principal_id": "human:owner"}, 201)
	send := func(conn string, want int) {
		post("outbox/peer-dispatch", map[string]any{"effect_id": "out", "connector_id": conn, "target_peer": "agent:test"}, want)
	}
	send("off", 409)
	send("acp", 409)
	egress := func(inf, ch string) {
		c, v, _ := r.callJSON("PUT", "/api/v1/projects/default/egress", map[string]string{"inference_egress": inf, "channel_connector_egress": ch}, nil)
		if c != 200 {
			t.Fatal(c, v)
		}
	}
	egress("cloud_allowed", "none")
	send("openrouter-grok", 409)
	egress("loopback_only", "standard")
	send("openrouter-grok", 409)
	egress("cloud_allowed", "standard")
	send("openrouter-grok", 201)
	if err := r.st.MarkEffectDispatched(t.Context(), "out", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := r.st.DB().Exec("UPDATE external_effects SET target_ref='other' WHERE effect_id='out'"); err == nil {
		t.Fatal("in-flight peer was rebound")
	}
	egress("loopback_only", "none")
	if err := r.st.FinalizePeerDispatchAtomic(t.Context(), "out", "", "confirmed", "receipt", 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	c, v, _ := r.callJSON("GET", "/api/v1/outbox/out", nil, nil)
	if c != 200 || v["status"] != "confirmed" {
		t.Fatal(c, v)
	}
}

func TestIssue161Scope(t *testing.T) {
	data, err := os.ReadFile("../../ci/lean_coverage_baseline.json")
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		Manifest []struct {
			Path     string
			Critical bool
		} `json:"scope_manifest"`
	}
	if err = json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	for _, entry := range report.Manifest {
		if entry.Path == "internal/run/control.go" && entry.Critical {
			return
		}
	}
	t.Fatal("run control missing from critical manifest")
}

func TestIssue164MissingIsExplicit(t *testing.T) {
	r := newAPITestRig(t)
	c, v, _ := r.callJSON("POST", "/api/v1/tools/hash-read", map[string]string{"path": "missing.txt"}, nil)
	if c != 404 || v["code"] != "file_missing" {
		t.Fatal("missing file is not distinguished", c, v)
	}
}
