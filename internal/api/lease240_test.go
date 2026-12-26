package api

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// LeanRein.StatefulConformance.lease_single_winner
// LeanRein.StatefulConformance.recover_retry_idempotent
func TestLease240(t *testing.T) {
	d := cases204(t)
	r := d.r
	now := int64(1700000000)
	r.st.NowFunc = func() time.Time { return time.Unix(now, 0) }
	prepare := func(id string) int {
		code, _, _ := r.callJSON("POST", "/api/v1/outbox/peer-dispatch", map[string]any{"effect_id": id, "connector_id": "openrouter-grok", "target_peer": "agent:or-grok", "unleased": true}, nil)
		return code
	}
	if got := prepare("timed"); got != 201 {
		t.Fatal(got)
	}
	claim := func(worker string, want int) {
		got, _, _ := r.callJSON("POST", "/api/v1/outbox/timed/claim", map[string]any{"worker_id": worker}, nil)
		if got != want {
			t.Fatalf("LEASE_BOUNDARY now=%d worker=%s got=%d want=%d", now, worker, got, want)
		}
	}
	claim("a", 200)
	now += 120
	claim("b", 409)
	now++
	claim("b", 200)
	claim("c", 409)
	var expiry int64
	if err := r.st.DB().QueryRow("SELECT lease_expires_at FROM external_effects WHERE effect_id='timed' AND lease_owner='b'").Scan(&expiry); err != nil || expiry != now+120 {
		t.Fatal(expiry, err)
	}
	d.must("CREATE TEMP TRIGGER fail_clear BEFORE UPDATE OF lease_owner ON external_effects WHEN NEW.lease_owner IS NULL BEGIN SELECT RAISE(ABORT,'injected'); END")
	if got := prepare("rollback"); got != 409 {
		t.Fatalf("split prepare returned %d", got)
	}
	var n int
	if err := r.st.DB().QueryRow("SELECT count(*) FROM external_effects WHERE effect_id='rollback'").Scan(&n); err != nil || n != 0 {
		t.Fatal("partial prepare", n, err)
	}
}

// LeanRein.StatefulConformance.unclaimed_pair
func TestUnleased240(t *testing.T) {
	const bin = "../../spec/.lake/build/bin/leanrein-oracle"
	if _, err := os.Stat(bin); os.IsNotExist(err) && os.Getenv("LEANREIN_REQUIRE_ORACLE") == "" {
		t.Skip("build Lean oracle for parity")
	}
	out, err := exec.Command(bin, "pending-lease").Output()
	flags := strings.Fields(string(out))
	if err != nil || len(flags) != 4 {
		t.Fatal(err, flags)
	}
	r := cases204(t).r
	now := int64(1700000000)
	r.st.NowFunc = func() time.Time { return time.Unix(now, 0) }
	c, _, _ := r.callJSON("POST", "/api/v1/outbox/peer-dispatch", map[string]any{"effect_id": "pending", "connector_id": "openrouter-grok", "target_peer": "agent:or-grok", "unleased": true}, nil)
	if c != 201 {
		t.Fatal(c)
	}
	now += 121
	_, recovered, err := r.st.RecoverStaleRunsAndLeases(t.Context(), 120)
	if err != nil || recovered != 0 {
		t.Fatal("UNCLAIMED_LEASE recovered", recovered, err)
	}
	var idx int
	if err := r.st.DB().QueryRow("SELECT 2*(lease_owner IS NOT NULL)+(lease_expires_at IS NOT NULL) FROM external_effects WHERE effect_id='pending' AND status='prepared'").Scan(&idx); err != nil || flags[idx] != "true" {
		t.Fatal("UNCLAIMED_LEASE invalid pair", idx, err)
	}
	c, _, _ = r.callJSON("POST", "/api/v1/outbox/pending/claim", map[string]any{"worker_id": "a"}, nil)
	if c != 200 {
		t.Fatal("UNCLAIMED_LEASE claim", c)
	}
}
