package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/tjm8874/LeanRein/internal/store"
	"github.com/tjm8874/LeanRein/internal/tools"
)

// Covers Theorems 13–15:
// - LeanRein.SessionRun.share_same_project_and_frozen
// - LeanRein.SessionRun.tombstone_irreversible
// - LeanRein.SessionRun.outbox_single_winner_and_revoke_cancel
func TestAPIBoundary_ShareTombstoneAndOutboxTheorems(t *testing.T) {
	rig := newAPITestRig(t)
	if err := rig.st.BootstrapProject(context.Background(), store.BootstrapParams{ProjectID: "other-proj"}); err != nil {
		t.Fatal(err)
	}

	_, ev1, _ := rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/events", map[string]any{"text": "日本語トリグラム検索対象メッセージ"}, nil)
	_, ev2, _ := rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/events", map[string]any{"text": "frozen-boundary-event"}, nil)
	_, ev3, _ := rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/events", map[string]any{"text": "beyond-frozen-boundary"}, nil)
	id1 := int64(ev1["event_id"].(float64))
	id2 := int64(ev2["event_id"].(float64))
	id3 := int64(ev3["event_id"].(float64))

	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/fork", map[string]any{
		"child_session_id": "sess-target", "forked_at_event_id": id2,
	}, nil)

	// Japanese trigram FTS5 search over HTTP
	cSearch, sRes, _ := rig.callJSON(http.MethodGet, `/api/v1/search?q="トリグラム検索"`, nil, nil)
	if cSearch != http.StatusOK || len(sRes["results"].([]any)) != 1 {
		t.Fatalf("Japanese trigram search failed: code=%d res=%+v", cSearch, sRes)
	}

	// Theorem 13: LeanRein.SessionRun.share_same_project_and_frozen
	// Cross-project share (default -> sess-other-proj) MUST fail (409)
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/topics/share", map[string]any{
		"share_id": "sh-cross", "source_session_id": "sess-default", "target_session_id": "sess-other-proj",
		"frozen_max_event_id": id2, "event_ids": []int64{id1},
	}, nil); c != http.StatusConflict {
		t.Fatalf("expected 409 on cross-project share, got %d", c)
	}
	// Event id3 == frozen_max_event_id + 1 MUST fail (409)
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/topics/share", map[string]any{
		"share_id": "sh-over", "source_session_id": "sess-default", "target_session_id": "sess-target",
		"frozen_max_event_id": id2, "event_ids": []int64{id3},
	}, nil); c != http.StatusConflict {
		t.Fatalf("expected 409 on event > frozen_max_event_id, got %d", c)
	}
	// Exact frozen boundary id2 == frozen_max_event_id succeeds (201)
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/topics/share", map[string]any{
		"share_id": "sh-valid", "source_session_id": "sess-default", "target_session_id": "sess-target",
		"frozen_max_event_id": id2, "event_ids": []int64{id1, id2},
	}, nil); c != http.StatusCreated {
		t.Fatalf("valid frozen share failed: %d", c)
	}

	_, before, _ := rig.callJSON(http.MethodGet, "/api/v1/topics/share/sh-valid", nil, nil)
	first := int64(before["items"].([]any)[0].(map[string]any)["item_id"].(float64))
	if c, _, _ := rig.callJSON(http.MethodPatch, "/api/v1/topics/share-items/"+jsonNumber(first), map[string]any{"excerpt_text": "sampletext", "scrubbed_tombstone": 1}, nil); c != http.StatusConflict {
		t.Fatalf("dirty initial tombstone: got %d", c)
	}
	// Theorem 14: LeanRein.SessionRun.tombstone_irreversible
	if c, _, _ := rig.callJSON(http.MethodDelete, "/api/v1/events/"+jsonNumber(id1), nil, nil); c != http.StatusOK {
		t.Fatalf("delete event failed: %d", c)
	}
	_, shRes, _ := rig.callJSON(http.MethodGet, "/api/v1/topics/share/sh-valid", nil, nil)
	item0 := shRes["items"].([]any)[0].(map[string]any)
	if int(item0["scrubbed_tombstone"].(float64)) != 1 || item0["excerpt_text"].(string) != "[deleted_by_author]" {
		t.Fatalf("expected tombstone scrub, got %+v", item0)
	}
	itemID := int64(item0["item_id"].(float64))
	if c, _, _ := rig.callJSON(http.MethodPatch, "/api/v1/topics/share-items/"+jsonNumber(itemID), map[string]any{
		"excerpt_text": "resurrected", "scrubbed_tombstone": 0,
	}, nil); c != http.StatusConflict {
		t.Fatalf("tombstone_irreversible violated: expected 409, got %d", c)
	}

	// Theorem 15: LeanRein.SessionRun.outbox_single_winner_and_revoke_cancel
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/outbox/peer-dispatch", map[string]any{
		"effect_id": "ob-race", "connector_id": "openrouter-grok", "target_peer": "agent:or-grok", "unleased": true,
	}, nil)
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/outbox/ob-race/claim", map[string]any{"worker_id": "w1"}, nil); c != http.StatusOK {
		t.Fatalf("worker 1 lease claim failed: %d", c)
	}
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/outbox/ob-race/claim", map[string]any{"worker_id": "w2"}, nil); c != http.StatusConflict {
		t.Fatalf("single-winner lease violated: worker 2 got %d", c)
	}
	// Prepared outbox auto-canceled + payload NULLed on egress downgrade!
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/outbox/peer-dispatch", map[string]any{
		"effect_id": "ob-downgrade", "connector_id": "openrouter-grok", "target_peer": "agent:or-grok",
	}, nil)
	_, _, _ = rig.callJSON(http.MethodPut, "/api/v1/projects/default/egress", map[string]any{"inference_egress": "loopback_only"}, nil)
	_, obState, _ := rig.callJSON(http.MethodGet, "/api/v1/outbox/ob-downgrade", nil, nil)
	if obState["status"].(string) != "canceled_before_dispatch" || !obState["payload_scrubbed"].(bool) {
		t.Fatalf("expected canceled_before_dispatch + payload_scrubbed, got %+v", obState)
	}
}

// Covers Theorems 16–21:
// - LeanRein.ApprovalAcl.taint_monotonic
// - LeanRein.ApprovalAcl.write_local_no_approval_fatigue
// - LeanRein.ApprovalAcl.high_risk_requires_fresh_biometric_challenge
// - LeanRein.ApprovalAcl.delegated_policy_blocks_external_taint_release
// - LeanRein.ApprovalAcl.cross_family_quorum_sound
// - LeanRein.ApprovalAcl.release_requires_five_smoke_and_auto_yanks
func TestAPIBoundary_ApprovalQuorumAndReleaseTheorems(t *testing.T) {
	rig := newAPITestRig(t)

	// Theorem 16: LeanRein.ApprovalAcl.taint_monotonic
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/runs", map[string]any{"run_id": "run-taint", "prompt": "p"}, nil)
	for _, next := range []string{"repo_pinned", "external"} {
		if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/runs/run-taint/taint", map[string]any{"taint_class": next}, nil); c != http.StatusOK {
			t.Fatalf("taint upgrade to %s failed: %d", next, c)
		}
	}
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/runs/run-taint/taint", map[string]any{"taint_class": "none", "force_raw_db": true}, nil); c != http.StatusConflict {
		t.Fatalf("taint_monotonic trigger failed to block downgrade: %d", c)
	}

	// Theorem 17: LeanRein.ApprovalAcl.write_local_no_approval_fatigue
	for _, tc := range []string{"none", "repo_pinned", "external"} {
		_, rRes, _ := rig.callJSON(http.MethodPost, "/api/v1/risk/evaluate", map[string]any{
			"action_scope": "tool_call", "side_effect_class": "write_local", "taint_class": tc, "isolated_worktree": true,
		}, nil)
		if int(rRes["risk_score_bps"].(float64)) != 1500 || !rRes["auto_allow"].(bool) {
			t.Fatalf("write_local_no_approval_fatigue violated under taint=%s: %+v", tc, rRes)
		}
	}

	// Theorem 18: LeanRein.ApprovalAcl.high_risk_requires_fresh_biometric_challenge
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(pub)
	pemStr := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))

	// Wearable spoofing visual_diff_capable=true MUST fail (409)
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/devices", map[string]any{
		"device_id": "dev-wear-spoof", "device_kind": "biometric_wearable", "device_label": "Watch",
		"public_key_pem": pemStr, "biometric_capable": true, "visual_diff_capable": true,
	}, nil); c != http.StatusConflict {
		t.Fatalf("expected 409 on wearable visual_diff spoofing, got %d", c)
	}
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/devices", map[string]any{
		"device_id": "dev-wear", "device_kind": "biometric_wearable", "device_label": "Watch",
		"public_key_pem": pemStr, "biometric_capable": true, "visual_diff_capable": false,
	}, nil)
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/devices", map[string]any{
		"device_id": "dev-phone", "device_kind": "smartphone_pwa", "device_label": "iPhone FaceID",
		"public_key_pem": pemStr, "biometric_capable": true, "visual_diff_capable": true,
	}, nil)

	// Boundary 7499 bps with session_token -> 200 OK!
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/approvals", map[string]any{
		"approval_id": "ap-7499", "target_resource": "res1", "risk_score_bps": 7499,
	}, nil)
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/approvals/ap-7499", map[string]any{"use_session_token": true}, nil); c != http.StatusOK {
		t.Fatalf("expected 7499 bps session_token to succeed, got %d", c)
	}
	// Boundary 7500 bps with session_token -> 409 rejected!
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/approvals", map[string]any{
		"approval_id": "ap-7500", "action_scope": "scm_release", "target_resource": "tag:v0.9.5", "risk_score_bps": 7500,
	}, nil)
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/approvals/ap-7500", map[string]any{"use_session_token": true}, nil); c != http.StatusConflict {
		t.Fatalf("expected 7500 bps session_token to fail (409), got %d", c)
	}
	// Plain raw key signature WITHOUT WebAuthn UV assertion on 7500 bps MUST fail (#1)!
	_, chRes, _ := rig.callJSON(http.MethodPost, "/api/v1/approvals/ap-7500/challenge", map[string]any{
		"challenge_id": "ch-7500", "device_id": "dev-phone",
	}, nil)
	rawSig := ed25519.Sign(priv, []byte(chRes["signing_message"].(string)))
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/approvals/ap-7500", map[string]any{
		"device_id": "dev-phone", "challenge_id": "ch-7500", "signature_hex": hex.EncodeToString(rawSig),
	}, nil); c != http.StatusConflict {
		t.Fatalf("expected plain key signature without WebAuthn UV=1 to fail (409), got %d", c)
	}
	// Fresh 1-time challenge + WebAuthn UV=1 assertion -> 200 approved!
	ad7500, cd7500, sp7500 := store.BuildWebAuthnAssertion("localhost", rig.ts.URL, 1, true, true, []byte(chRes["signing_message"].(string)))
	waSig := ed25519.Sign(priv, sp7500)
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/approvals/ap-7500", map[string]any{
		"device_id": "dev-phone", "challenge_id": "ch-7500",
		"webauthn_assertion": map[string]any{
			"rp_id":                  "localhost",
			"authenticator_data_b64": base64.StdEncoding.EncodeToString(ad7500),
			"client_data_json_b64":   base64.StdEncoding.EncodeToString(cd7500),
			"signature_hex":          hex.EncodeToString(waSig),
		},
	}, nil); c != http.StatusOK {
		t.Fatalf("valid WebAuthn UV=1 biometric challenge approval failed: %d", c)
	}
	// Replay of consumed challenge ch-7500 on another approval MUST fail (409)!
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/approvals", map[string]any{
		"approval_id": "ap-replay", "action_scope": "scm_release", "target_resource": "tag:v0.9.5", "risk_score_bps": 7500,
	}, nil)
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/approvals/ap-replay", map[string]any{
		"device_id": "dev-phone", "challenge_id": "ch-7500",
		"webauthn_assertion": map[string]any{
			"rp_id":                  "localhost",
			"authenticator_data_b64": base64.StdEncoding.EncodeToString(ad7500),
			"client_data_json_b64":   base64.StdEncoding.EncodeToString(cd7500),
			"signature_hex":          hex.EncodeToString(waSig),
		},
	}, nil); c != http.StatusConflict {
		t.Fatalf("expected challenge replay to be blocked (409), got %d", c)
	}
	// trust_core_override (9500 bps) from wearable (visual_diff_capable=0) MUST fail (409)!
	_, apCoreRes, _ := rig.callJSON(http.MethodPost, "/api/v1/approvals", map[string]any{
		"approval_id": "ap-core", "action_scope": "trust_core_override", "target_resource": "ci/trust_core.paths", "risk_score_bps": 9500,
	}, nil)
	_, chWear, _ := rig.callJSON(http.MethodPost, "/api/v1/approvals/ap-core/challenge", map[string]any{"challenge_id": "ch-wear", "device_id": "dev-wear"}, nil)
	adW, cdW, spW := store.BuildWebAuthnAssertion("localhost", rig.ts.URL, 1, true, true, []byte(chWear["signing_message"].(string)))
	sigWear := ed25519.Sign(priv, spW)
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/approvals/ap-core", map[string]any{
		"device_id": "dev-wear", "challenge_id": "ch-wear",
		"webauthn_assertion": map[string]any{
			"rp_id":                  "localhost",
			"authenticator_data_b64": base64.StdEncoding.EncodeToString(adW),
			"client_data_json_b64":   base64.StdEncoding.EncodeToString(cdW),
			"signature_hex":          hex.EncodeToString(sigWear),
			"displayed_diff_sha256":  apCoreRes["summary_sha256"],
		},
	}, nil); c != http.StatusConflict {
		t.Fatalf("expected trust_core_override on wearable to fail (409), got %d", c)
	}

	// Theorem 19: LeanRein.ApprovalAcl.delegated_policy_blocks_external_taint_release (persistent DB playbook & run taint)
	_, _ = rig.st.DB().Exec("INSERT INTO owner_playbooks(playbook_id, project_id, owner_principal_id, trigger_phrase, action_template_json, max_risk_score_bps, require_biometric, enabled, created_at) VALUES ('pb-1','default','human:owner','go','{}',5000,1,1,1000)")
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/runs", map[string]any{"run_id": "run-clean", "prompt": "clean", "taint_class": "none"}, nil)
	for _, blocked := range []map[string]any{
		{"mode": "playbook", "playbook_id": "pb-1", "run_id": "run-taint", "action_scope": "tool_call"},
		{"mode": "playbook", "playbook_id": "pb-1", "run_id": "run-clean", "action_scope": "scm_release"},
		{"mode": "playbook", "playbook_id": "pb-1", "run_id": "run-clean", "action_scope": "scm_merge"},
		{"mode": "playbook", "playbook_id": "pb-1", "run_id": "run-clean", "action_scope": "trust_core_override"},
	} {
		if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/approvals/delegated", blocked, nil); c != http.StatusConflict {
			t.Fatalf("delegated_policy_blocks_external_taint_release violated for %+v: got %d", blocked, c)
		}
	}

	// Theorem 20: LeanRein.ApprovalAcl.cross_family_quorum_sound
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/chains", map[string]any{"chain_id": "ch-q"}, nil)
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/collab/rounds", map[string]any{
		"chain_id": "ch-q", "round_no": 1, "target_sha256": "sha-t", "lead_principal_id": "agent:local-qwen4",
		"lead_model_family": "qwen", "required_reviewers": []string{"agent:or-grok", "agent:or-gpt"}, "min_distinct_families": 3,
	}, nil)
	if c, _, _ := rig.callJSON(http.MethodPatch, "/api/v1/collab/rounds/ch-q/1", map[string]any{}, nil); c != http.StatusConflict {
		t.Fatalf("expected immutable collab_round to reject PATCH (409), got %d", c)
	}
	// Self-review & spoofed model_family MUST fail (409)
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/collab/verdicts", map[string]any{
		"chain_id": "ch-q", "round_no": 1, "reviewed_target_sha256": "sha-t", "reviewer_principal_id": "agent:local-qwen4", "model_family": "qwen", "verdict": "approve",
	}, nil); c != http.StatusConflict {
		t.Fatalf("expected self-review to fail (409), got %d", c)
	}
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/collab/verdicts", map[string]any{
		"chain_id": "ch-q", "round_no": 1, "reviewed_target_sha256": "sha-t", "reviewer_principal_id": "agent:or-grok", "model_family": "claude", "verdict": "approve",
	}, nil); c != http.StatusConflict {
		t.Fatalf("expected spoofed model_family to fail (409), got %d", c)
	}
	// Only 1 of 2 required reviewers -> quorum_met == false
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/collab/verdicts", map[string]any{
		"chain_id": "ch-q", "round_no": 1, "reviewed_target_sha256": "sha-t", "reviewer_principal_id": "agent:or-grok", "model_family": "grok", "verdict": "approve",
	}, nil)
	_, q1, _ := rig.callJSON(http.MethodGet, "/api/v1/collab/rounds/ch-q/1/quorum", nil, nil)
	if q1["quorum_met"].(bool) {
		t.Fatalf("quorum should be false with missing required reviewer: %+v", q1)
	}
	// 2nd distinct family approves with 0 P0/P1 -> quorum_met == true (qwen + grok + gpt = 3 families)
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/collab/verdicts", map[string]any{
		"chain_id": "ch-q", "round_no": 1, "reviewed_target_sha256": "sha-t", "reviewer_principal_id": "agent:or-gpt", "model_family": "gpt", "verdict": "approve",
	}, nil)
	_, q2, _ := rig.callJSON(http.MethodGet, "/api/v1/collab/rounds/ch-q/1/quorum", nil, nil)
	if !q2["quorum_met"].(bool) || int(q2["distinct_families_count"].(float64)) != 3 {
		t.Fatalf("expected quorum_met=true with 3 families, got %+v", q2)
	}

	// Theorem 21: LeanRein.ApprovalAcl.release_requires_five_smoke_and_auto_yanks
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/releases", map[string]any{
		"release_id": "rel-bad-sha", "semver_tag": "v0.9.5", "merge_commit_sha": "aaa", "tag_target_commit_sha": "bbb", "approval_id": "ap-7500",
	}, nil); c != http.StatusConflict {
		t.Fatalf("expected tag!=merge SHA to fail (409), got %d", c)
	}
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/releases", map[string]any{
		"release_id": "rel-1", "semver_tag": "v0.9.5", "merge_commit_sha": "abc123", "tag_target_commit_sha": "abc123", "approval_id": "ap-7500",
	}, nil)
	// 30 MiB + 1 byte (31457281) MUST fail (409)!
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/releases/rel-1/receipts", map[string]any{
		"target_platform": "darwin/arm64", "asset_sha256": "h0", "byte_size": 31457281, "upload_status": "smoke_verified",
	}, nil); c != http.StatusConflict {
		t.Fatalf("expected 30MiB+1 asset to fail (409), got %d", c)
	}
	targets := []string{"darwin/arm64", "linux/amd64", "linux/arm64", "windows/amd64", "windows/arm64"}
	for i := 0; i < 4; i++ {
		_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/releases/rel-1/receipts", map[string]any{
			"target_platform": targets[i], "asset_sha256": "sha", "byte_size": 31457280, "upload_status": "smoke_verified",
		}, nil)
	}
	// Only 4 of 5 smoke_verified -> publish MUST fail (409)!
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/releases/rel-1/publish", nil, nil); c != http.StatusConflict {
		t.Fatalf("expected publish with 4/5 targets to fail (409), got %d", c)
	}
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/releases/rel-1/receipts", map[string]any{
		"target_platform": targets[4], "asset_sha256": "sha", "byte_size": 31457280, "upload_status": "smoke_verified",
	}, nil)
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/releases/rel-1/publish", nil, nil); c != http.StatusOK {
		t.Fatalf("publish with 5/5 targets failed: %d", c)
	}
	if c, _, _ := rig.callJSON(http.MethodPatch, "/api/v1/releases/rel-1/receipts", nil, nil); c != http.StatusConflict {
		t.Fatalf("expected post-publish receipt mutation to fail (409), got %d", c)
	}
	// Failed post-release recheck MUST atomically auto-yank!
	_, yankRes, _ := rig.callJSON(http.MethodPost, "/api/v1/releases/rel-1/rechecks", map[string]any{
		"target_platform": "linux/amd64", "observed_sha256": "corrupted", "check_status": "hash_mismatch",
	}, nil)
	if yankRes["release_stage"].(string) != "yanked" {
		t.Fatalf("release_recheck_auto_yank failed: %+v", yankRes)
	}
}

// Covers Theorems 22–23:
// - LeanRein.HashEdit.atomic_preserve_on_mismatch
// - LeanRein.HashEdit.rewind_restores_exact_tree
func TestAPIBoundary_HashEditAndRewindTheorems(t *testing.T) {
	rig := newAPITestRig(t)

	// Theorem 22: LeanRein.HashEdit.atomic_preserve_on_mismatch
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/tools/hash-edit", map[string]any{
		"path": ".env", "hunks": []map[string]any{},
	}, nil); c != http.StatusForbidden {
		t.Fatalf("expected 403 on .env hash-edit, got %d", c)
	}
	h1 := tools.LineHash("line1")
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/tools/hash-edit", map[string]any{
		"path": "app.txt",
		"hunks": []map[string]any{
			{"start_line": 1, "expected_hash": h1, "replacement": "MOD1"},
			{"start_line": 2, "expected_hash": "dead", "replacement": "MOD2"},
		},
	}, nil); c != http.StatusConflict {
		t.Fatalf("expected 409 on stale LINE#HASH, got %d", c)
	}
	diskAfterMismatch, _ := os.ReadFile(filepath.Join(rig.wsDir, "app.txt"))
	if string(diskAfterMismatch) != "line1\nline2\nline3\n" {
		t.Fatalf("atomic_preserve_on_mismatch violated on disk: %q", string(diskAfterMismatch))
	}

	// Theorem 23: LeanRein.HashEdit.rewind_restores_exact_tree
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/sessions/sess-default/runs", map[string]any{"run_id": "run-rw", "prompt": "rw"}, nil)
	_, snap1, _ := rig.callJSON(http.MethodPost, "/api/v1/runs/run-rw/snapshots", map[string]any{"step_no": 1}, nil)
	tree1 := snap1["tree_sha"].(string)

	// Valid hash-edit mutates app.txt + create stray untracked file
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/tools/hash-edit", map[string]any{
		"path":  "app.txt",
		"hunks": []map[string]any{{"start_line": 1, "expected_hash": h1, "replacement": "MUTATED"}},
	}, nil); c != http.StatusOK {
		t.Fatalf("valid hash-edit failed: %d", c)
	}
	_ = os.WriteFile(filepath.Join(rig.wsDir, "stray.tmp"), []byte("junk"), 0o644)
	_, _, _ = rig.callJSON(http.MethodPost, "/api/v1/runs/run-rw/snapshots", map[string]any{"step_no": 2, "summary": "after"}, nil)

	// Rewind to unknown step 99 -> 404, current state untouched
	if c, _, _ := rig.callJSON(http.MethodPost, "/api/v1/runs/run-rw/rewind", map[string]any{"step_no": 99}, nil); c != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown step_no, got %d", c)
	}
	// Rewind to step 1 -> exact tree1 restored and stray.tmp cleaned!
	cRw, rwRes, _ := rig.callJSON(http.MethodPost, "/api/v1/runs/run-rw/rewind", map[string]any{"step_no": 1}, nil)
	if cRw != http.StatusOK || rwRes["restored_tree_sha"].(string) != tree1 {
		t.Fatalf("rewind_restores_exact_tree violated: code=%d res=%+v want=%s", cRw, rwRes, tree1)
	}
	restoredDisk, _ := os.ReadFile(filepath.Join(rig.wsDir, "app.txt"))
	if string(restoredDisk) != "line1\nline2\nline3\n" {
		t.Fatalf("app.txt not restored byte-for-byte: %q", string(restoredDisk))
	}
	if _, err := os.Stat(filepath.Join(rig.wsDir, "stray.tmp")); !os.IsNotExist(err) {
		t.Fatal("stray.tmp should have been removed by worktree rewind")
	}
}
