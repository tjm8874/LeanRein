package api

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	leanrein "github.com/tjm8874/LeanRein"
	"github.com/tjm8874/LeanRein/internal/automation"
	"github.com/tjm8874/LeanRein/internal/policy"
)

type recheckVector struct {
	Stage, Status, Next string
	Yank                bool
}

func recheckVectors(t *testing.T) []recheckVector {
	t.Helper()
	var v struct {
		Rows []recheckVector `json:"recheck_vectors"`
	}
	if err := json.Unmarshal(leanrein.OracleVectorsJSON, &v); err != nil || len(v.Rows) != 18 {
		t.Fatalf("recheck vectors: %d, err=%v", len(v.Rows), err)
	}
	return v.Rows
}

// LeanRein.SSOTIr.recheck_published_failures_only, LeanRein.SSOTIr.recheck_agrees_with_approval
// and LeanRein.SSOTIr.recheck_result_exact. The extracted functions are covered by
// LeanRein.Bridge.release_recheck_guard, LeanRein.Bridge.shouldYankRelease_refines,
// LeanRein.Bridge.release_recheck_result_guard and LeanRein.Bridge.matchesReleaseRecheck_refines.
func TestIssue187RecheckParity(t *testing.T) {
	for _, v := range recheckVectors(t) {
		yank := policy.ShouldYankRelease(v.Stage, v.Status)
		if yank != v.Yank {
			t.Fatalf("ISSUE_187_RECHECK_PARITY: %+v got %t", v, yank)
		}
		for _, old := range []string{"pending", "passed", "failed", "yanked"} {
			for _, stage := range []string{v.Stage, "published", "yanked"} {
				for _, smoke := range []string{"pending", "passed", "failed", "yanked"} {
					want := stage == v.Next && ((v.Yank && smoke == "yanked") || (!v.Yank && smoke == old))
					if policy.MatchesReleaseRecheck(yank, v.Stage, old, stage, smoke) != want {
						t.Fatalf("ISSUE_187_RESULT_PARITY: %+v smoke=%s -> %s/%s", v, old, stage, smoke)
					}
				}
			}
		}
	}
}

func seedRecheckRelease(t *testing.T, rig *apiTestRig, id, stage, hash string) string {
	t.Helper()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := rig.st.DB().Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO approval_challenges VALUES (?,?,'default','dev187','scm_release',?,'hash','sum',1,9999999999,NULL)`,
		"ch-"+id, "ap-"+id, "tag:"+id)
	exec(`INSERT INTO approvals VALUES (?,'default',NULL,'run',NULL,'human:owner','owner','scm_release','interactive',
		NULL,NULL,'release','write_external','ext',?,'hash','release','sum',8000,9999999998,9999999999,'pending',
        NULL,NULL,NULL,NULL,NULL,NULL,NULL)`, "ap-"+id, "tag:"+id)
	exec(`UPDATE approvals SET status='approved',approved_via_device_id='dev187',challenge_id=?,assurance_proof_sha256='biometric_sig_release_sha256',auth_assurance='hardware_biometric',decided_by_principal='human:owner',decided_at=2 WHERE approval_id=?`, "ch-"+id, "ap-"+id)
	exec(`INSERT INTO release_ledgers VALUES (?,'default',?,'#187','task',NULL,'1.8.7','{"g0":"passed"}',
		'sha','sha','sha','tree','{"go":"1.27"}','{}',?,'merged','pending',NULL,NULL,NULL)`, id, id, "ap-"+id)
	for _, p := range automation.RequiredTier1Platforms {
		exec(`INSERT INTO release_asset_receipts VALUES (?,?,?,10,'smoke_verified',3)`, id, p, hash)
	}
	smoke := "pending"
	var publishedAt any
	if stage == "published" {
		smoke = "passed"
		publishedAt = 4
	}
	exec(`UPDATE release_ledgers SET release_stage=?, post_release_smoke_status=?, published_at=? WHERE release_id=?`,
		stage, smoke, publishedAt, id)
	return smoke
}

func TestIssue187BothWriters(t *testing.T) {
	rig := newAPITestRig(t)
	db := rig.st.DB()
	if _, err := db.Exec(`INSERT INTO paired_devices VALUES ('dev187','human:owner','biometric_wearable',
		'Finger Charm','pem_charm',1,0,0,'active',1,NULL)`); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for name, body := range map[string]string{"passed": "good", "hash_mismatch": "bad"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte("good")))
	const platform = "linux/amd64"
	call := func(id, status string) (int, map[string]any) {
		code, reply, _ := rig.callJSON(http.MethodPost, "/api/v1/releases/"+id+"/rechecks", map[string]any{
			"target_platform": platform, "observed_sha256": "submitted", "check_status": status,
		}, nil)
		return code, reply
	}
	check := func(id, status string) (string, error) {
		return automation.RecheckPublishedAssets(context.Background(), rig.st, id,
			[]automation.ReleaseAssetFile{{Platform: platform, FilePath: filepath.Join(dir, status)}})
	}
	seedRecheckRelease(t, rig, "sibling", "published", hash)
	assertParent := func(id, expectedStage, expectedSmoke string) {
		t.Helper()
		var stage, smoke string
		err := db.QueryRow("SELECT release_stage,post_release_smoke_status FROM release_ledgers WHERE release_id=?", id).Scan(&stage, &smoke)
		if err != nil || stage != expectedStage || smoke != expectedSmoke {
			t.Fatalf("%s got %s/%s, want %s/%s: %v", id, stage, smoke, expectedStage, expectedSmoke, err)
		}
	}
	for i, v := range recheckVectors(t) {
		for _, writer := range []string{"api", "automation"} {
			id := fmt.Sprintf("%s-%d", writer, i)
			smoke := seedRecheckRelease(t, rig, id, v.Stage, hash)
			if v.Yank {
				smoke = "yanked"
			}
			if writer == "api" {
				code, reply := call(id, v.Status)
				if code != http.StatusCreated || reply["release_stage"] != v.Next || reply["post_release_smoke_status"] != smoke {
					t.Fatalf("API %+v: %d %v", v, code, reply)
				}
			} else if stage, err := check(id, v.Status); err != nil || stage != v.Next {
				t.Fatalf("automatic %+v: %s %v", v, stage, err)
			}
			var status string
			if err := db.QueryRow("SELECT check_status FROM release_rechecks WHERE release_id=?", id).Scan(&status); err != nil || status != v.Status {
				t.Fatalf("recorded %s, want %s: %v", status, v.Status, err)
			}
			assertParent(id, v.Next, smoke)
			assertParent("sibling", "published", "passed")
		}
	}
	// Inject a one-column update on this disposable DB. Both writers must
	// roll back the parent and the evidence row on disagreement with Lean.
	if _, err := db.Exec(`DROP TRIGGER release_recheck_auto_yank;
		CREATE TRIGGER release_recheck_auto_yank AFTER INSERT ON release_rechecks
		BEGIN UPDATE release_ledgers SET release_stage='yanked' WHERE release_id=NEW.release_id; END;`); err != nil {
		t.Fatal(err)
	}
	if code, _ := call("sibling", "hash_mismatch"); code != http.StatusConflict {
		t.Fatalf("inconsistent API recheck: %d", code)
	}
	if _, err := check("sibling", "download_failed"); err == nil {
		t.Fatal("automated recheck accepted a partial parent update")
	}
	assertParent("sibling", "published", "passed")
	var rows int
	if err := db.QueryRow("SELECT COUNT(*) FROM release_rechecks WHERE release_id='sibling'").Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("rolled-back checks: %d, %v", rows, err)
	}
}
