package api

import (
	"strings"
	"testing"
)

// LeanRein.StatefulConformance.pin_drift_rejected
func TestPin249(t *testing.T) {
	r := newAPITestRig(t)
	const orig = `{"type":"object","required":["a"],"properties":{"a":{"type":"string","maxLength":8,"enum":["x"]}},"additionalProperties":false}`
	verify := func(name, cls, schema string, pin, drop int) {
		t.Helper()
		input := map[string]any{"server_id": "srv", "approve_new": true, "tools": []map[string]any{{"tool_name": name, "description": "fixed", "schema_json": schema, "side_effect_class": cls}}}
		c, out, _ := r.callJSON("POST", "/api/v1/mcp/verify-pins", input, nil)
		list, ok := out["dropped"].([]any)
		if c != 200 || !ok || len(list) != drop || out["pinned"] != float64(pin) {
			t.Fatalf("PIN_DRIFT %s %s got %d %v", name, cls, c, out)
		}
	}
	verify("lookup", "read", orig, 1, 0)
	verify("lookup", "destructive", orig, 0, 1)
	verify("lookup", "", orig, 0, 1)
	verify("lookup", "read", orig, 0, 0)
	for _, pair := range [][2]string{{`"a"]`, `]`}, {":8", ":9"}, {`["x"]`, `["x","y"]`}, {"false", "true"}, {`"string"`, `["string","null"]`}, {":8", ":7"}} {
		verify("lookup", "read", strings.Replace(orig, pair[0], pair[1], 1), 0, 1)
	}
	verify("number", "read", `{"maximum":9007199254740992}`, 1, 0)
	verify("number", "read", `{"maximum":9007199254740993}`, 0, 1)
	verify("default", "", `{"b":1,"a":2}`, 1, 0)
	verify("default", "write_external", `{"a":2,"b":1}`, 0, 0)
}
