package api

import (
	"net/http"
	"reflect"
	"testing"
)

type releaseReceipt199 struct {
	Release, Platform, Hash string
	Size                    int64
	Status                  string
	Verified                int64
}

func releaseRig199(t *testing.T) *apiTestRig {
	t.Helper()
	rig := newAPITestRig(t)
	if _, err := rig.st.DB().Exec(`INSERT INTO paired_devices VALUES ('dev187','human:owner','biometric_wearable',
		'Finger Charm','pem_charm',1,0,0,'active',1,NULL)`); err != nil {
		t.Fatal(err)
	}
	return rig
}

func receipts199(t *testing.T, rig *apiTestRig, id string) []releaseReceipt199 {
	t.Helper()
	rows, err := rig.st.DB().Query(`SELECT release_id,target_platform,asset_sha256,byte_size,upload_status,verified_at
		FROM release_asset_receipts WHERE release_id=? ORDER BY target_platform`, id)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []releaseReceipt199
	for rows.Next() {
		var r releaseReceipt199
		if err := rows.Scan(&r.Release, &r.Platform, &r.Hash, &r.Size, &r.Status, &r.Verified); err != nil {
			t.Fatal(err)
		}
		got = append(got, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return got
}

// This file can run on v2.0.1 without the newly generated policy or vectors.
func TestIssue199RetainReceiptsAfterYank(t *testing.T) {
	rig := releaseRig199(t)
	seedRecheckRelease(t, rig, "frozen", "published", "original")
	before := receipts199(t, rig, "frozen")
	if len(before) != 5 {
		t.Fatal(before)
	}
	code, reply, _ := rig.callJSON(http.MethodPost, "/api/v1/releases/frozen/rechecks", map[string]any{
		"target_platform": "linux/amd64", "observed_sha256": "different", "check_status": "hash_mismatch",
	}, nil)
	if code != http.StatusCreated || reply["release_stage"] != "yanked" || reply["post_release_smoke_status"] != "yanked" {
		t.Fatalf("recheck: %d %v", code, reply)
	}
	if code, _, _ = rig.callJSON(http.MethodPatch, "/api/v1/releases/frozen/receipts", nil, nil); code != http.StatusConflict {
		t.Errorf("ISSUE_199_RECEIPTS_NOT_FROZEN: PATCH returned %d", code)
	}
	for _, stmt := range []string{
		"UPDATE release_asset_receipts SET verified_at=verified_at+1 WHERE release_id='frozen'",
		"DELETE FROM release_asset_receipts WHERE release_id='frozen' AND target_platform='linux/amd64'",
		"UPDATE release_ledgers SET published_at=NULL WHERE release_id='frozen'",
	} {
		if _, err := rig.st.DB().Exec(stmt); err == nil {
			t.Errorf("ISSUE_199_RECEIPTS_NOT_FROZEN: %s", stmt)
		}
		if !reflect.DeepEqual(receipts199(t, rig, "frozen"), before) {
			t.Errorf("ISSUE_199_RECEIPTS_NOT_FROZEN: receipt contents changed after %s", stmt)
		}
	}
}
