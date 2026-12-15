package api

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tjm8874/LeanRein/internal/policy"
	"github.com/tjm8874/LeanRein/internal/tools"
)

// Keep this fixture executable against v2.0.2 as well as the new schema.
type issueDB struct {
	t *testing.T
	r *apiTestRig
}

func cases204(t *testing.T) issueDB { return issueDB{t, newAPITestRig(t)} }

func (d issueDB) must(q string, a ...any) {
	d.t.Helper()
	if _, e := d.r.st.DB().Exec(q, a...); e != nil {
		d.t.Fatal(q, e)
	}
}

func (d issueDB) reject(n int, q string, a ...any) {
	d.t.Helper()
	if _, e := d.r.st.DB().Exec(q, a...); e == nil {
		d.t.Errorf("ISSUE_%d_ACCEPTED: %s", n, q)
	}
}

func (d issueDB) run(id string) {
	d.t.Helper()
	d.must("INSERT INTO runs(run_id,session_id,requester_principal_id,billing_project_id,idempotency_key,request_sha256,profile_id,profile_version,status,started_at) VALUES (?,'sess-default','human:owner','default',?,'sha','default',1,'queued',1)", id, id)
	d.must("UPDATE runs SET status='running' WHERE run_id=?", id)
}

func (d issueDB) post(path string, body any) {
	d.t.Helper()
	if c, b, _ := d.r.callJSON("POST", "/api/v1/"+path, body, nil); c != 200 {
		d.t.Fatalf("%s: %d %v", path, c, b)
	}
}

const effect204 = "INSERT INTO external_effects(effect_id,project_id,run_id,run_id_audit,session_id_audit,target_kind,target_ref,effect_idempotency_key,canonical_req_sha256,approval_id,status,updated_at) VALUES (?,'default',?,?,'sess-default','scm_issue','ref',?,'hash',?,?,1)"
const reserve204 = "INSERT INTO usage_ledger(reservation_id,run_id,run_id_audit,project_id,accounting_day_utc,pricing_version,endpoint_id,model,reserved_micro_usd,state,created_at) VALUES (?,?,'r','default','2026-12-14','1','local','m',600000,'reserved',1)"

func TestIssue204JointWrites(t *testing.T) {
	d := cases204(t)
	d.run("r")
	var spec struct {
		Vectors [][]any `json:"joint_vectors"`
	}
	raw, e := os.ReadFile("../../config/sql_schema_contract.leanrein.json")
	if e != nil || json.Unmarshal(raw, &spec) != nil {
		t.Fatal("missing SQL contract")
	}
	// The pre-fix contract had no joint vectors.
	if spec.Vectors == nil {
		spec.Vectors = [][]any{{"res:", "confirmed", false}}
	} else if len(spec.Vectors) != 9 {
		t.Fatal("incomplete joint matrix")
	}
	for _, v := range spec.Vectors {
		pre, st, want := v[0].(string), v[1].(string), v[2].(bool)
		if policy.CanRefundLedgerForEffect(st) != want {
			t.Fatal(v)
		}
		for _, order := range []string{"lsr", "lrs", "srl"} {
			d.must("SAVEPOINT scenario")
			d.must(reserve204, "x", "r")
			d.must(effect204, "e", "r", "r", "k", nil, "prepared")
			d.must("UPDATE external_effects SET status='dispatched_unknown'")
			sql := map[rune]string{'l': "UPDATE external_effects SET external_receipt_id='" + pre + "x'", 's': "UPDATE external_effects SET status='" + st + "'", 'r': "UPDATE usage_ledger SET state='refunded'"}
			for i, k := range order {
				if i == 2 && !want {
					d.reject(204, sql[k])
				} else {
					d.must(sql[k])
				}
			}
			d.must("ROLLBACK TO scenario; RELEASE scenario")
		}
	}
}

const simple205 = "INSERT INTO approvals(approval_id,project_id,run_id,run_id_audit,requested_by_principal,tool_name,side_effect_class,target_resource,canonical_args_hash,command_preview,summary_sha256,risk_score_bps,idle_expires_at,hard_expires_at,status) VALUES (?,'default',?,?,'human:owner','t','write_external','ref','hash','cmd','sha',100,9999999998,9999999999,?)"

func (d issueDB) approval(id string, run any, audit string) {
	d.must(simple205, id, run, audit, "pending")
	d.must("UPDATE approvals SET status='approved',decided_by_principal='human:owner',decided_at=1,auth_assurance='session_token' WHERE approval_id=?", id)
}

func TestIssue205Lifecycle(t *testing.T) {
	d := cases204(t)
	d.run("r")
	d.must("UPDATE runs SET status='completed'")
	d.reject(205, "INSERT OR REPLACE INTO runs(run_id,session_id,requester_principal_id,billing_project_id,idempotency_key,request_sha256,profile_id,profile_version,status,started_at) VALUES ('r','sess-default','human:owner','default','r','sha','default',1,'queued',1)")
	d.reject(205, simple205, "expired", nil, "manual", "expired")
	d.approval("a", "r", "r")
	d.reject(205, "UPDATE approvals SET target_resource='other',canonical_args_hash='changed'")
	d.reject(205, effect204, "direct", "r", "r", "direct", nil, "confirmed")
	d.must(effect204, "e", "r", "r", "k", "a", "prepared")
	d.must("UPDATE external_effects SET status='confirmed',external_receipt_id='A' WHERE effect_id='e'")
	d.reject(205, "UPDATE external_effects SET external_receipt_id='B' WHERE effect_id='e'")
	d.reject(205, "UPDATE approvals SET consumed_by_effect_id=NULL")
	d.reject(205, strings.Replace(effect204, "INSERT", "INSERT OR REPLACE", 1), "other", "r", "r", "k", nil, "prepared")
	d.reject(205, strings.Replace(simple205, "INSERT", "INSERT OR REPLACE", 1), "a", "r", "r", "pending")
}

func TestIssue206DeletedRun(t *testing.T) {
	d := cases204(t)
	d.run("a")
	d.run("b")
	d.approval("bound", "a", "a")
	d.must("UPDATE runs SET tainted=1,taint_class='external' WHERE run_id='b'")
	d.must("DELETE FROM runs WHERE run_id='a'")
	d.reject(206, effect204, "e", "b", "b", "k", "bound", "prepared")
	d.approval("free", nil, "manual")
	d.must(effect204, "f", "b", "b", "free", "free", "prepared")
}

func TestIssue207MixedCancel(t *testing.T) {
	d := cases204(t)
	d.run("r")
	d.must(reserve204, "inference", "r")
	d.must(reserve204, "before", "r")
	d.must(effect204, "e", "r", "r", "k", nil, "prepared")
	d.must("UPDATE external_effects SET external_receipt_id='res:before'")
	d.must(effect204, "unlinked", "r", "r", "other", nil, "prepared")
	d.post("runs/r/cancel", map[string]string{"reason": "stop"})
	var state string
	if err := d.r.st.DB().QueryRow("SELECT state FROM usage_ledger WHERE reservation_id='before'").Scan(&state); err != nil || state != "refunded" {
		t.Fatal(state, err)
	}
	if c, _, _ := d.r.callJSON("POST", "/api/v1/budget/settle", map[string]any{"reservation_id": "inference", "actual_micro_usd": 550000}, nil); c != 200 {
		t.Fatalf("ISSUE_207_ACCEPTED: mixed cancellation refunded inference, settle=%d", c)
	}
	var cost int
	if err := d.r.st.DB().QueryRow("SELECT settled_micro_usd FROM usage_ledger WHERE reservation_id='inference'").Scan(&cost); err != nil || cost != 550000 {
		t.Fatal(cost, err)
	}
}

func TestIssue208HardLinks(t *testing.T) {
	for _, name := range []string{".env", ".ssh/id", ".git/config", "ci/trust_core.paths"} {
		root := t.TempDir()
		src := filepath.Join(root, name)
		if e := os.MkdirAll(filepath.Dir(src), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(src, []byte("secret"), 0600); e != nil {
			t.Fatal(e)
		}
		if e := os.Link(src, filepath.Join(root, "alias")); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(filepath.Join(root, "normal"), []byte("ok"), 0600); e != nil {
			t.Fatal(e)
		}
		tmp, cleanup, e := prepareEphemeralSandboxWorktree(root, "")
		if e != nil {
			t.Fatal(e)
		}
		defer cleanup()
		if _, e = os.Stat(filepath.Join(tmp, "alias")); !os.IsNotExist(e) {
			t.Errorf("ISSUE_208_ACCEPTED: alias of %s copied", name)
		}
		if b, e := os.ReadFile(filepath.Join(tmp, "normal")); e != nil || string(b) != "ok" {
			t.Fatal(e)
		}
		_, e = tools.RunSandboxed(context.Background(), tools.SandboxSpec{WorktreeDir: root, Command: []string{"true"}})
		if e == nil || !strings.Contains(e.Error(), "hard link") {
			t.Errorf("ISSUE_208_ACCEPTED: no preflight for %s: %v", name, e)
		}
		if b, e := os.ReadFile(src); e != nil || string(b) != "secret" {
			t.Fatal(e)
		}
	}
}

func TestIssue209FrozenReturn(t *testing.T) {
	d := cases204(t)
	d.run("r")
	const loop = `{"Stop":"paused_takeover","HumanTakeover":true}`
	d.must("UPDATE runs SET status='reconcile_required',stop_reason='stale_heartbeat_timeout',human_takeover=1,loop_state_json=?", loop)
	d.post("runs/r/return-control", nil)
	var reason, raw string
	var takeover bool
	if err := d.r.st.DB().QueryRow("SELECT stop_reason,loop_state_json,human_takeover FROM runs").Scan(&reason, &raw, &takeover); err != nil {
		t.Fatal(err)
	}
	if reason != "stale_heartbeat_timeout" || raw != loop || !takeover {
		t.Errorf("ISSUE_209_ACCEPTED: %s %s %v", reason, raw, takeover)
	}
}

func (d issueDB) scm(id, scope, target string, deadline int64) {
	d.must("INSERT INTO approval_challenges VALUES (?,?, 'default','dev',?,?,'main@sha','sum',1,9999999999,NULL)", id, id, scope, target)
	d.must("INSERT INTO approvals VALUES (?,'default',NULL,'manual',NULL,'human:owner','owner',?,'interactive',NULL,NULL,'scm','write_external','ext',?,'main@sha','cmd','sum',8000,?,?,'pending',NULL,NULL,NULL,NULL,NULL,NULL,NULL)", id, scope, target, deadline, deadline)
	d.must("UPDATE approvals SET status='approved',approved_via_device_id='dev',challenge_id=?,assurance_proof_sha256='biometric_sig_test',auth_assurance='hardware_biometric',decided_by_principal='human:owner',decided_at=2 WHERE approval_id=?", id, id)
}

func TestIssue210Claims(t *testing.T) {
	d := cases204(t)
	d.must("INSERT INTO paired_devices VALUES ('dev','human:owner','biometric_wearable','dev','pem',1,0,0,'active',1,NULL)")
	const merge = "INSERT INTO merge_queue VALUES ('default','main',?,?,'sha','merged',1)"
	const rel = `INSERT INTO release_ledgers VALUES (?,'default',?,'#210','task',NULL,'1','{"g0":"passed"}','sha','sha','sha','tree','{"go":"1.27"}','{}',?,'merged','pending',NULL,NULL,NULL)`
	for i, delta := range []int64{-1, 0, 60} {
		id := fmt.Sprint(i + 1)
		deadline := time.Now().Unix() + delta
		d.scm("m"+id, "scm_merge", "pr:"+id, deadline)
		d.scm("a"+id, "scm_release", "tag:v"+id, deadline)
		if delta <= 0 {
			d.reject(210, merge, i+1, "pr:"+id)
			d.reject(210, rel, id, "v"+id, "a"+id)
			continue
		}
		d.must(merge, i+1, "pr:"+id)
		d.must("INSERT INTO merge_queue VALUES ('default','main',20,?,'sha','queued',1)", "pr:"+id)
		d.reject(210, "UPDATE merge_queue SET status='merged' WHERE position=20")
		d.must("UPDATE merge_queue SET status='aborted' WHERE position=20")
		d.reject(210, merge, 10, "pr:"+id)
		d.must(rel, id, "v"+id, "a"+id)
		d.must("UPDATE release_ledgers SET release_stage='tagged' WHERE release_id=?", id)
		d.must("DELETE FROM release_ledgers WHERE release_id=?", id)
		d.reject(210, rel, "other", "v"+id, "a"+id)
	}
}
