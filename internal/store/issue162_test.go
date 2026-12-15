package store

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"testing"

	"github.com/tjm8874/LeanRein/internal/policy"
)

func TestIssue162GuardBoundaries(t *testing.T) {
	if policy.IsValidPeerConnectorSpec("local", "loopback", "api_key", "") ||
		policy.CanPreparePeerDispatchEgress(false, "local", "loopback", "loopback_only", "none", "", "", "") ||
		policy.CanPreparePeerDispatchEgress(true, "vendor_api", "external_cloud", "cloud_allowed", "none", "", "", "") ||
		policy.CanPreparePeerDispatchEgress(true, "official_harness_acp", "external_cloud", "cloud_allowed", "standard", "id", "other", "owner") ||
		policy.CanUpdatePeerDispatchEgress("dispatched_unknown", "confirmed", false, true) {
		t.Fatal("G09_PEER_EGRESS_GUARD_BROKEN")
	}
}

func TestIssue162LeanGoSQLite(t *testing.T) {
	ctx := context.Background()
	st, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.BootstrapProject(ctx, BootstrapParams{ProjectID: "p", RootPath: t.TempDir(), InferenceEgress: "cloud_allowed", ChannelEgress: "standard"}); err != nil {
		t.Fatal(err)
	}
	db := st.DB()
	must := func(q string, args ...any) {
		t.Helper()
		if _, e := db.Exec(q, args...); e != nil {
			t.Fatal(q, e)
		}
	}
	must("INSERT INTO principals VALUES ('human:other','human','Other',NULL,'loopback',1)")
	const owner = "human:owner"
	for _, who := range []string{owner, "human:other"} {
		must(`INSERT INTO runs(run_id,session_id,requester_principal_id,billing_project_id,idempotency_key,request_sha256,profile_id,profile_version,tainted,taint_class,status,started_at)
   VALUES (?,'sess-p',?,'p',?,'sha','default',1,0,'none','queued',1)`, "run-"+who, who, who)
	}
	var lines []string
	var results []bool
	record := func(vector string, goOK bool, err error) {
		t.Helper()
		if (err == nil) != goOK {
			t.Fatalf("%s Go=%t SQL=%v", vector, goOK, err)
		}
		if err != nil && !strings.Contains(err.Error(), "constraint") {
			t.Fatalf("unexpected rejection %s: %v", vector, err)
		}
		lines = append(lines, vector)
		results = append(results, goOK)
	}
	const connector = `INSERT INTO peer_connectors(connector_id,vendor,transport,auth_kind,credential_ref,owner_principal_id,model_family,trust_zone,tos_review_ref,enabled,created_at)
  VALUES ('test','test',?,?,'ref',NULLIF(?,''),'model',?,'review',1,1)`
	for _, tr := range []string{"local", "vendor_api", "a2a", "signed_gateway", "official_harness_acp", "invalid"} {
		for _, zone := range []string{"loopback", "trusted_lan", "external_cloud", "invalid"} {
			for _, auth := range []string{"api_key", "oauth2", "mtls", "hmac", "vendor_cli_login", "none_loopback", "invalid"} {
				for _, who := range []string{"", owner} {
					_, err := db.Exec(connector, tr, auth, who, zone)
					record(strings.Join([]string{"connector", tr, zone, auth, who}, "|"), policy.IsValidPeerConnectorSpec(tr, zone, auth, who), err)
					must("DELETE FROM peer_connectors WHERE connector_id='test'")
				}
			}
		}
	}
	const insert = `INSERT INTO external_effects(effect_id,project_id,run_id,run_id_audit,session_id_audit,connector_id,target_kind,target_ref,effect_idempotency_key,canonical_req_sha256,status,updated_at)
   VALUES ('e','p',NULLIF(?,''),?,'sess-p','test','peer_dispatch','ref','key','sha',?,1)`
	for _, tr := range []string{"vendor_api", "official_harness_acp"} {
		auth := "api_key"
		if tr == "official_harness_acp" {
			auth = "vendor_cli_login"
		}
		must(connector, tr, auth, owner, "external_cloud")
		for _, enabled := range []bool{true, false} {
			must("UPDATE peer_connectors SET enabled=? WHERE connector_id='test'", enabled)
			for _, inf := range []string{"cloud_allowed", "loopback_only", "trusted_lan_only"} {
				for _, ch := range []string{"none", "allowlisted", "standard"} {
					must("UPDATE projects SET inference_egress=?,channel_connector_egress=? WHERE id='p'", inf, ch)
					for _, req := range []string{"", owner, "human:other"} {
						run := ""
						if req != "" {
							run = "run-" + req
						}
						_, e := db.Exec(insert, run, run, "prepared")
						allowed := policy.CanPreparePeerDispatchEgress(enabled, tr, "external_cloud", inf, ch, run, req, owner)
						record(fmt.Sprintf("prepare|%t|%s|external_cloud|%s|%s|%s|%s|%s", enabled, tr, inf, ch, run, req, owner), allowed, e)
						must("DELETE FROM external_effects")
						_, e = st.PreparePeerDispatch(ctx, PeerDispatchSpec{EffectID: "e", ProjectID: "p", RunID: run, ConnectorID: "test", SessionID: "sess-p", TargetPeerID: "ref", IdempotencyKey: "key", PayloadJSON: "{}"})
						if (e == nil) != allowed || e != nil && !strings.Contains(e.Error(), "peer dispatch violates") {
							t.Fatalf("store precheck %s: %v", lines[len(lines)-1], e)
						}
						must("DELETE FROM external_effects")
					}
				}
			}
		}
		must("DELETE FROM peer_connectors WHERE connector_id='test'")
	}
	must(connector, "local", "none_loopback", "", "loopback")
	for _, prev := range []string{"prepared", "dispatched_unknown", "reconcile_required"} {
		for _, next := range []string{"dispatched_unknown", "reconcile_required", "confirmed", "failed", "canceled_before_dispatch"} {
			if prev != next && !policy.CanFinalizeEffect(prev, next) {
				continue
			} // status FSM is a separate gate
			for _, enabled := range []bool{true, false} {
				for _, same := range []bool{true, false} {
					must("UPDATE peer_connectors SET enabled=1 WHERE connector_id='test'")
					must(insert, "", "audit", "prepared")
					must("UPDATE external_effects SET status=?", prev)
					must("UPDATE peer_connectors SET enabled=? WHERE connector_id='test'", enabled)
					ref := "ref"
					if !same {
						ref = "other"
					}
					_, e := db.Exec("UPDATE external_effects SET status=?,target_ref=?", next, ref)
					record(fmt.Sprintf("update|%s|%s|%t|%t", prev, next, same, enabled), policy.CanUpdatePeerDispatchEgress(prev, next, same, enabled), e)
					must("DELETE FROM external_effects")
				}
			}
		}
	}
	cmd := exec.Command("../../spec/.lake/build/bin/leanrein-oracle", "peer-batch")
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n"))
	raw, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatal(err, string(raw))
	}
	answers := strings.Fields(string(raw))
	if len(answers) != len(lines) {
		t.Fatal("incomplete Lean output", len(answers))
	}
	for i, v := range answers {
		if v != fmt.Sprint(results[i]) {
			t.Fatalf("%s Lean=%s Go/SQLite=%t", lines[i], v, results[i])
		}
	}
	t.Logf("%d peer vectors agree", len(lines))
}
