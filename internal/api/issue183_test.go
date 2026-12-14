package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	leanrein "github.com/tjm8874/LeanRein"
	"github.com/tjm8874/LeanRein/internal/capability"
	"github.com/tjm8874/LeanRein/internal/policy"
	"github.com/tjm8874/LeanRein/internal/run"
)

// LeanRein.SSOTIr.round_insert_iff, LeanRein.SSOTIr.round_connector_priority,
// LeanRein.SSOTIr.round_recorded_fallback, LeanRein.SSOTIr.round_without_binding
// and LeanRein.SSOTIr.round_immutable are exercised through LeanRein.Bridge.collab_round_guard
// and LeanRein.Bridge.canWriteCollabRound_refines.
func TestIssue183RoundParity(t *testing.T) {
	var vectors struct {
		Rows []struct {
			Update, Allow             bool
			ChainLead, Model, Prior   *string
			Lead, Family, ChainFamily string
		} `json:"round_vectors"`
	}
	if err := json.Unmarshal(leanrein.OracleVectorsJSON, &vectors); err != nil || len(vectors.Rows) != 52 {
		t.Fatalf("round vectors: got %d rows, err=%v", len(vectors.Rows), err)
	}
	value := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	for i, v := range vectors.Rows {
		got := policy.CanWriteCollabRound(v.Update, v.ChainLead != nil, v.Model != nil, v.Prior != nil,
			v.Lead, value(v.ChainLead), v.Family, v.ChainFamily, value(v.Model), value(v.Prior))
		if got != v.Allow {
			t.Fatalf("ISSUE_183_ROUND_PARITY: row %d got %t, want %t", i, got, v.Allow)
		}
	}
}

func TestIssue183RoundHTTP(t *testing.T) {
	rig := newAPITestRig(t)
	// Isolate the Go check on this disposable DB. A second SQLite rejection
	// must not hide a missing check in the API handler.
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := rig.st.DB().Exec(sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("DROP TRIGGER collab_round_guard_ins")
	exec("UPDATE space_members SET collab_role='observer', editor_mode='none' WHERE session_id='sess-default' AND collab_role='lead_editor'")
	exec("UPDATE space_members SET collab_role='lead_editor', editor_mode='artifact_only' WHERE session_id='sess-default' AND principal_id='human:owner'")
	const owner = "human:owner"
	for _, id := range []string{"probe", "unrelated"} {
		code, reply, _ := rig.callJSON(http.MethodPost, "/api/v1/chains", map[string]any{
			"chain_id": id, "lead_editor_principal_id": owner, "lead_model_family": "local",
		}, nil)
		if code != http.StatusCreated {
			t.Fatalf("create chain: %d %v", code, reply)
		}
	}
	exec("INSERT INTO run_model_families VALUES ('unrelated',?,'other','test')", owner)
	exec("INSERT INTO run_model_families VALUES ('probe','agent:local-qwen4','other','test')")
	post := func(no int, lead, family string, want int) {
		t.Helper()
		code, reply, _ := rig.callJSON(http.MethodPost, "/api/v1/collab/rounds", map[string]any{
			"chain_id": "probe", "round_no": no, "target_sha256": "sha",
			"lead_principal_id": lead, "lead_model_family": family,
			"required_reviewers": []string{"agent:or-gpt", "agent:or-grok"}, "min_distinct_families": 2,
		}, nil)
		if code != want {
			t.Fatalf("round %d: %d %v, want %d", no, code, reply, want)
		}
	}
	post(1, owner, "local", http.StatusCreated)
	post(2, "agent:local-qwen4", "local", http.StatusConflict)
	post(2, owner, "other", http.StatusConflict)
	exec("INSERT INTO run_model_families VALUES ('probe',?,'','test')", owner)
	post(2, owner, "local", http.StatusConflict)
	exec("UPDATE run_model_families SET model_family='other' WHERE chain_id='probe' AND principal_id=?", owner)
	post(2, owner, "local", http.StatusConflict)
	exec("UPDATE run_model_families SET model_family='local' WHERE chain_id='probe' AND principal_id=?", owner)
	post(2, owner, "local", http.StatusCreated)
}

func TestIssue183ReviewRound(t *testing.T) {
	rig := newAPITestRig(t)
	var calls atomic.Int32
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"model":"test","choices":[{"message":{"content":"{\"verdict\":\"approve\"}"}}],"usage":{"cost":0}}`)
	}))
	defer stub.Close()
	reg := run.DefaultPeerRegistry()
	keys := []string{"gpt", "grok"}
	for _, k := range keys {
		peer := reg[k]
		peer.Endpoint.BaseURL = stub.URL
		peer.Endpoint.CredentialRef = "none"
		peer.Endpoint.TrustZone = "loopback"
		reg[k] = peer
	}
	client := capability.NewClient(time.Second, 5*time.Second)
	review := func() (run.BlindReviewResult, error) {
		return run.RunCrossFamilyReview(context.Background(), rig.st, client, reg, run.BlindReviewRequest{
			ProjectID: "default", ArtifactText: "test", ReviewerPeers: keys, MinDistinctFamilies: 3,
		})
	}
	got, err := review()
	if err != nil || !got.QuorumMet || calls.Load() != 2 {
		t.Fatalf("review: %+v, %v, calls=%d", got, err, calls.Load())
	}
	var votes int
	if err := rig.st.DB().QueryRow("SELECT count(*) FROM review_verdicts WHERE chain_id=?", got.ChainID).Scan(&votes); err != nil || votes != 2 {
		t.Fatalf("recorded votes=%d: %v", votes, err)
	}
	// Change the connector between the two inserts. The runner must re-read
	// the binding, roll back the new chain and never contact either reviewer.
	if _, err := rig.st.DB().Exec(`DROP TRIGGER collab_round_guard_ins;
		CREATE TRIGGER changed_model AFTER INSERT ON collab_chains BEGIN
		UPDATE peer_connectors SET model_family='other' WHERE connector_id='local-qwen4'; END;`); err != nil {
		t.Fatal(err)
	}
	if _, err := review(); err == nil || calls.Load() != 2 {
		t.Fatalf("changed model: err=%v calls=%d", err, calls.Load())
	}
	var chains int
	if err := rig.st.DB().QueryRow("SELECT count(*) FROM collab_chains").Scan(&chains); err != nil || chains != 1 {
		t.Fatalf("chains after rollback=%d: %v", chains, err)
	}
}
