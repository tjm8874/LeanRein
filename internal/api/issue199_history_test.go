package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	leanrein "github.com/tjm8874/LeanRein"
	"github.com/tjm8874/LeanRein/internal/policy"
)

type publication199 struct {
	Stage   string
	Stamped bool
}

func publicationVectors199(t *testing.T) map[publication199]bool {
	t.Helper()
	var vectors struct {
		Rows []struct {
			publication199
			Frozen bool
		} `json:"publication_vectors"`
	}
	if err := json.Unmarshal(leanrein.OracleVectorsJSON, &vectors); err != nil || len(vectors.Rows) != 12 {
		t.Fatalf("publication vectors: %v, %d", err, len(vectors.Rows))
	}
	out := map[publication199]bool{}
	for _, v := range vectors.Rows {
		out[v.publication199] = v.Frozen
	}
	return out
}

// LeanRein.Bridge.release_receipts_guard and LeanRein.Bridge.releaseReceiptsFrozen_refines
// cover all inputs, including inconsistent stage/timestamp pairs in old records.
func TestIssue199PublicationParity(t *testing.T) {
	vectors := publicationVectors199(t)
	for _, stage := range []string{"merged", "tagged", "assets_uploading", "smoke_verifying", "published", "yanked"} {
		for _, stamped := range []bool{false, true} {
			v := publication199{stage, stamped}
			want, ok := vectors[v]
			if !ok || want != (stage == "published" || stamped) || policy.ReleaseReceiptsFrozen(stage, stamped) != want {
				t.Fatalf("ISSUE_199_PUBLICATION_PARITY: %+v expected %t, present=%t", v, want, ok)
			}
		}
	}
}

// LeanRein.SSOTIr.first_publication_requires_stamp
// LeanRein.SSOTIr.publication_timestamp_permanent
// LeanRein.SSOTIr.withdrawn_receipts_follow_history
func TestIssue199PublicationHistory(t *testing.T) {
	vectors := publicationVectors199(t)
	rig := releaseRig199(t)
	db := rig.st.DB()
	for _, c := range []struct{ id, stage, recheck string }{
		{"merged", "merged", ""}, {"tagged", "tagged", ""}, {"upload", "assets_uploading", ""},
		{"smoke", "smoke_verifying", ""}, {"abandoned", "yanked", ""}, {"live", "published", ""},
		{"mismatch", "published", "hash_mismatch"}, {"missing", "published", "download_failed"},
	} {
		t.Run(c.id, func(t *testing.T) {
			seedRecheckRelease(t, rig, c.id, c.stage, "original")
			path := "/api/v1/releases/" + c.id
			before := receipts199(t, rig, c.id)
			if len(before) != 5 {
				t.Fatal(before)
			}
			stage := c.stage
			if c.recheck != "" {
				status, reply, _ := rig.callJSON(http.MethodPost, path+"/rechecks", map[string]any{
					"target_platform": "linux/amd64", "observed_sha256": "different", "check_status": c.recheck,
				}, nil)
				if status != http.StatusCreated || reply["release_stage"] != "yanked" {
					t.Fatalf("recheck: %d %v", status, reply)
				}
				stage = "yanked"
			}
			var observed publication199
			err := db.QueryRow("SELECT release_stage,published_at IS NOT NULL FROM release_ledgers WHERE release_id=?", c.id).
				Scan(&observed.Stage, &observed.Stamped)
			v := publication199{stage, c.stage == "published"}
			frozen, ok := vectors[v]
			if err != nil || !ok || observed != v || !slices.Equal(before, receipts199(t, rig, c.id)) {
				t.Fatalf("history: %+v vs %+v: %v", observed, v, err)
			}
			for _, stmt := range []string{
				"UPDATE release_asset_receipts SET verified_at=verified_at+1 WHERE release_id=?",
				"DELETE FROM release_asset_receipts WHERE release_id=?",
			} {
				tx, err := db.Begin()
				if err != nil {
					t.Fatal(err)
				}
				res, writeErr := tx.Exec(stmt, c.id)
				if err := tx.Rollback(); err != nil {
					t.Fatal(err)
				}
				if frozen {
					if writeErr == nil || !strings.Contains(writeErr.Error(), "published release_asset_receipts") {
						t.Fatalf("wrong rejection: %s: %v", stmt, writeErr)
					}
				} else {
					if writeErr != nil {
						t.Fatal(writeErr)
					}
					if n, err := res.RowsAffected(); err != nil || n != 5 {
						t.Fatalf("updated %d: %v", n, err)
					}
				}
			}
			status, body, _ := rig.callJSON(http.MethodPatch, path+"/receipts", nil, nil)
			if frozen {
				msg, _ := body["error"].(string)
				if status != http.StatusConflict || !strings.Contains(msg, "published release_asset_receipts") {
					t.Fatalf("PATCH: %d %v", status, body)
				}
				status, body, _ = rig.callJSON(http.MethodPost, path+"/receipts", map[string]any{
					"target_platform": "linux/amd64", "asset_sha256": "replacement", "byte_size": 11, "upload_status": "smoke_verified",
				}, nil)
				msg, _ = body["error"].(string)
				if status != http.StatusConflict || !strings.Contains(msg, "published release_asset_receipts") {
					t.Fatalf("POST: %d %v", status, body)
				}
			} else {
				if status != http.StatusOK {
					t.Fatalf("draft PATCH: %d %v", status, body)
				}
				for i := range before {
					before[i].Hash = "tampered"
				}
			}
			if !slices.Equal(before, receipts199(t, rig, c.id)) {
				t.Fatal("unexpected change to five receipts")
			}
		})
	}
}
