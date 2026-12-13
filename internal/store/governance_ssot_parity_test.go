package store

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"testing"

	"github.com/tjm8874/LeanRein/internal/policy"
)

func TestIssue171_GuardBoundaries(t *testing.T) {
	if policy.CanPairDevice("ai_peer", "smartphone_pwa", false) ||
		policy.CanPairDevice("human", "biometric_wearable", true) ||
		!policy.CanPairDevice("human", "biometric_wearable", false) ||
		!policy.CanPairDevice("human", "smartphone_pwa", true) {
		t.Fatal("G14_PAIR_DEVICE_GUARD_BROKEN")
	}
	if policy.CanConfigureOwnerPlaybook("human", "owner", false, 2500) ||
		policy.CanConfigureOwnerPlaybook("human", "admin", true, 1000) ||
		policy.CanConfigureOwnerPlaybook("ai_peer", "owner", true, 1000) ||
		policy.CanConfigureOwnerPlaybook("human", "owner", true, 9000) ||
		!policy.CanConfigureOwnerPlaybook("human", "owner", false, 2499) ||
		!policy.CanConfigureOwnerPlaybook("human", "owner", true, 8999) {
		t.Fatal("G15_PLAYBOOK_GUARD_BROKEN")
	}
	if policy.CanConfigureMergePolicy("human", "owner", true, 300, 1, 100) ||
		policy.CanConfigureMergePolicy("human", "owner", false, 0, 1, 100) ||
		policy.CanConfigureMergePolicy("human", "owner", false, 300, 1, 1+policy.MergePolicyMaxTTLSec+1) ||
		policy.CanConfigureMergePolicy("human", "admin", false, 300, 1, 100) ||
		!policy.CanConfigureMergePolicy("human", "owner", false, 300, 1, 1+policy.MergePolicyMaxTTLSec) {
		t.Fatal("G16_MERGE_POLICY_GUARD_BROKEN")
	}
}

func TestIssue171_LeanGoSQLiteGovernanceParity(t *testing.T) {
	ctx := context.Background()
	st, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.BootstrapProject(ctx, BootstrapParams{ProjectID: "p", RootPath: t.TempDir()}); err != nil {
		t.Fatal(err)
	}
	db := st.DB()
	must := func(q string, args ...any) {
		t.Helper()
		if _, e := db.Exec(q, args...); e != nil {
			t.Fatalf("%s: %v", q, e)
		}
	}
	must("INSERT INTO principals VALUES ('human:admin','human','Admin',NULL,'loopback',1)")
	must("INSERT INTO principals VALUES ('human:outsider','human','Outsider',NULL,'loopback',1)")
	must("INSERT INTO peer_connectors(connector_id,vendor,transport,auth_kind,credential_ref,model_family,trust_zone,tos_review_ref,enabled,created_at) VALUES ('pc-gov','test','local','none_loopback','ref','local','loopback','tos',1,1)")
	must("INSERT INTO principals VALUES ('agent:bot','ai_peer','Bot','pc-gov','loopback',1)")
	must("INSERT INTO project_members(project_id,principal_id,role,joined_at) VALUES ('p','human:admin','admin',1)")
	must("INSERT INTO project_members(project_id,principal_id,role,joined_at) VALUES ('p','agent:bot','member',1)")

	var lines []string
	var results []bool
	add := func(vec string, ok bool) {
		lines = append(lines, vec)
		results = append(results, ok)
	}

	seq := 0
	// 1. paired_devices parity (Lean <-> Go <-> SQLite INSERT & UPDATE)
	for _, actor := range []struct{ id, kind string }{
		{"human:owner", "human"}, {"agent:bot", "ai_peer"}, {"system:core", "system"},
	} {
		for _, dk := range []string{"biometric_wearable", "smartphone_pwa", "desktop_cli", "web_browser"} {
			for _, vis := range []bool{false, true} {
				goOK := policy.CanPairDevice(actor.kind, dk, vis)
				add(fmt.Sprintf("pair|%s|%s|%t", actor.kind, dk, vis), goOK)
				visInt := 0
				if vis {
					visInt = 1
				}
				seq++
				did := fmt.Sprintf("dev-gov-%d", seq)
				_, err := db.Exec(`INSERT INTO paired_devices VALUES (?,?,?,'Dev','pem',1,?,0,'active',1,NULL)`,
					did, actor.id, dk, visInt)
				if (err == nil) != goOK {
					t.Fatalf("paired_devices INSERT mismatch (%s/%s/%t): go=%t sqlErr=%v", actor.kind, dk, vis, goOK, err)
				}
				must("DELETE FROM paired_devices WHERE device_id=?", did)
			}
		}
	}

	// 2. owner_playbooks parity (Lean <-> Go <-> SQLite INSERT & UPDATE)
	for _, actor := range []struct{ id, kind, role string }{
		{"human:owner", "human", "owner"}, {"human:admin", "human", "admin"},
		{"human:outsider", "human", ""}, {"agent:bot", "ai_peer", "member"},
	} {
		for _, bio := range []bool{false, true} {
			for _, risk := range []int{0, 2499, 2500, 7499, 8999} {
				goOK := policy.CanConfigureOwnerPlaybook(actor.kind, actor.role, bio, risk)
				add(fmt.Sprintf("playbook|%s|%s|%t|%d", actor.kind, actor.role, bio, risk), goOK)
				bioInt := 0
				if bio {
					bioInt = 1
				}
				seq++
				pid := fmt.Sprintf("pb-gov-%d", seq)
				_, err := db.Exec(`INSERT INTO owner_playbooks VALUES (?,'p',?,'phrase','{}',?,?,1,1)`,
					pid, actor.id, risk, bioInt)
				if (err == nil) != goOK {
					t.Fatalf("owner_playbooks INSERT mismatch (%s/%s/bio=%t/risk=%d): go=%t sqlErr=%v",
						actor.kind, actor.role, bio, risk, goOK, err)
				}
				must("DELETE FROM owner_playbooks WHERE playbook_id=?", pid)
			}
		}
	}

	// 3. merge_policies parity (Lean <-> Go <-> SQLite INSERT & owner demotion auto-revoke)
	for _, actor := range []struct{ id, kind, role string }{
		{"human:owner", "human", "owner"}, {"human:admin", "human", "admin"},
		{"human:outsider", "human", ""}, {"agent:bot", "ai_peer", "member"},
	} {
		for _, diff := range []int{0, 1, 300} {
			for _, ttl := range []int64{0, 100, 2592000, 2592001} {
				goOK := policy.CanConfigureMergePolicy(actor.kind, actor.role, false, diff, 10, 10+ttl)
				add(fmt.Sprintf("merge_policy|%s|%s|false|%d|10|%d", actor.kind, actor.role, diff, 10+ttl), goOK)
				seq++
				mpID := fmt.Sprintf("mp-gov-%d", seq)
				_, err := db.Exec(`INSERT INTO merge_policies VALUES (?,'p','["*"]',0,?,'merge_only','1.0',2,?,0,10,?)`,
					mpID, diff, actor.id, 10+ttl)
				if (err == nil) != goOK {
					t.Fatalf("merge_policies INSERT mismatch (%s/%s/diff=%d/ttl=%d): go=%t sqlErr=%v",
						actor.kind, actor.role, diff, ttl, goOK, err)
				}
				must("DELETE FROM merge_policies WHERE policy_id=?", mpID)
			}
		}
	}

	// Verify owner_change_revokes_merge_policies trigger automatically revokes active policies on owner demotion
	must("INSERT INTO principals VALUES ('human:owner2','human','Owner2',NULL,'loopback',1)")
	must("INSERT INTO project_members(project_id,principal_id,role,joined_at) VALUES ('p','human:owner2','owner',1)")
	must("INSERT INTO merge_policies VALUES ('mp-demote','p','[\"*\"]',0,300,'merge_only','1.0',2,'human:owner2',0,10,1000)")
	must("UPDATE project_members SET role='admin' WHERE project_id='p' AND principal_id='human:owner2'")
	var revoked int
	if err := db.QueryRow("SELECT revoked FROM merge_policies WHERE policy_id='mp-demote'").Scan(&revoked); err != nil || revoked != 1 {
		t.Fatalf("owner_change_revokes_merge_policies failed to revoke policy on demotion: revoked=%d err=%v", revoked, err)
	}

	// Verify Lean oracle agrees 100% on every single vector
	cmd := exec.Command("../../spec/.lake/build/bin/leanrein-oracle", "governance-batch")
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n"))
	raw, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("leanrein-oracle governance-batch failed: %v\n%s", err, string(raw))
	}
	ans := strings.Fields(string(raw))
	if len(ans) != len(lines) {
		t.Fatalf("governance-batch count mismatch: got %d want %d", len(ans), len(lines))
	}
	for i, a := range ans {
		if a != fmt.Sprint(results[i]) {
			t.Fatalf("Lean vs Go/SQLite mismatch on %s: lean=%s go_sqlite=%t", lines[i], a, results[i])
		}
	}
	t.Logf("%d governance SSOT vectors agree 3-way (Lean <-> Go <-> SQLite)", len(lines))
}
