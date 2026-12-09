package automation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/tjm8874/LeanRein/internal/principal"
	"github.com/tjm8874/LeanRein/internal/store"
)

func TestGate0SCMGuardMergeQueueAndFiveAssetAutoYank(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.BootstrapProject(ctx, store.BootstrapParams{ProjectID: "default"}); err != nil {
		t.Fatal(err)
	}

	// 1. Direct push to main MUST be blocked
	if _, err := ValidateAndRecordSCM(ctx, st, SCMActionRequest{
		ProjectID: "default", TargetKind: "scm_push", BranchRef: "main", ChangedFiles: []string{"cmd/leanrein/main.go"},
	}); !errors.Is(err, ErrProtectedBranch) {
		t.Fatalf("expected ErrProtectedBranch on main, got %v", err)
	}

	// 2. Diff touching any Gate-0 protected path (`spec/*.lean`, `db/schema.sql`, `CODEOWNERS`) MUST be blocked!
	for _, coreFile := range []string{"spec/LeanRein/BudgetLedger.lean", "db/schema.sql", "ci/trust_core.paths", "CODEOWNERS"} {
		if !IsTrustCorePath(coreFile) {
			t.Fatalf("expected %s to match IsTrustCorePath", coreFile)
		}
		if _, err := ValidateAndRecordSCM(ctx, st, SCMActionRequest{
			ProjectID: "default", TargetKind: "scm_pr", BranchRef: "leanrein/fix-1", ChangedFiles: []string{coreFile},
		}); !errors.Is(err, ErrTrustCoreProtected) {
			t.Fatalf("expected ErrTrustCoreProtected for %s, got %v", coreFile, err)
		}
	}

	// 3. Open PR cap (max_open_agent_prs = 3): PRs 1, 2, 3 succeed; PR 4 blocked!
	for i := 1; i <= 3; i++ {
		if _, err := ValidateAndRecordSCM(ctx, st, SCMActionRequest{
			ProjectID: "default", TargetKind: "scm_pr", BranchRef: "leanrein/feat", TargetRef: "PR",
			ChangedFiles: []string{"internal/api/server.go"},
		}); err != nil {
			t.Fatalf("PR %d should succeed: %v", i, err)
		}
	}
	if _, err := ValidateAndRecordSCM(ctx, st, SCMActionRequest{
		ProjectID: "default", TargetKind: "scm_pr", BranchRef: "leanrein/feat-4",
		ChangedFiles: []string{"internal/api/server.go"},
	}); !errors.Is(err, ErrRateLimitExceeded) {
		t.Fatalf("expected 4th open PR to hit ErrRateLimitExceeded, got %v", err)
	}

	// 4. Merge Queue serialization + mandatory scm_merge approval trigger
	if _, err := EnqueueMerge(ctx, st, "default", "main", "pr#42", "sha-42"); err != nil {
		t.Fatal(err)
	}
	// Duplicate live PR entry rejected by partial unique index `merge_queue_one_live_entry`
	if _, err := EnqueueMerge(ctx, st, "default", "main", "pr#42", "sha-42"); err == nil {
		t.Fatal("expected duplicate live PR in merge_queue to fail")
	}
	// Completing merge without approved scm_merge MUST fail SQLite trigger!
	if err := CompleteMerge(ctx, st, "default", "pr#42"); err == nil {
		t.Fatal("expected merge without scm_merge approval to fail trigger")
	}

	// Pair hardware biometric device to approve scm_merge & scm_release
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(pub)
	pemStr := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	if err := st.PairDevice(ctx, store.DeviceRegistration{
		DeviceID: "dev-bio", PrincipalID: "human:owner", DeviceKind: "smartphone_pwa",
		DeviceLabel: "Owner Phone", PublicKeyPEM: pemStr, BiometricCapable: true, VisualDiffCapable: true,
	}); err != nil {
		t.Fatal(err)
	}
	var signSeq uint32
	approveBiometric := func(apprID string, scope principal.ActionScope, target string) {
		t.Helper()
		if err := st.CreatePendingApproval(ctx, store.PendingApprovalReq{
			ApprovalID: apprID, ProjectID: "default", RequestedBy: "system:core",
			ActionScope: scope, ToolName: string(scope), SideEffectClass: principal.EffectWriteExternal,
			TargetResource: target, CanonicalArgsHash: "h", CommandPreview: target, RiskScoreBps: 7500,
		}); err != nil {
			t.Fatal(err)
		}
		cp, err := st.IssueChallenge(ctx, "ch-"+apprID, apprID, "dev-bio", 180)
		if err != nil {
			t.Fatal(err)
		}
		signSeq++
		ad, cd, sp := store.BuildWebAuthnAssertion("localhost", "http://localhost:8420", signSeq, true, true, cp.SigningMessage())
		sig := ed25519.Sign(priv, sp)
		if _, err := st.ApproveWithDeviceProof(ctx, apprID, "human:owner", "dev-bio", cp.ChallengeID, nil, &store.WebAuthnAssertion{
			RPID: "localhost", AuthenticatorData: ad, ClientDataJSON: cd, Signature: sig,
		}); err != nil {
			t.Fatal(err)
		}
	}

	approveBiometric("ap-merge-42", principal.ScopeSCMMerge, "pr#42")
	if err := CompleteMerge(ctx, st, "default", "pr#42"); err != nil {
		t.Fatalf("expected approved merge to complete: %v", err)
	}

	// 5. 5-Asset physical binary verification & post-publish tampering Auto-Yank!
	approveBiometric("ap-rel-100", principal.ScopeSCMRelease, "tag:v1.0.0")
	dir := t.TempDir()
	var assets []ReleaseAssetFile
	for _, plat := range RequiredTier1Platforms {
		safeName := filepath.Clean(plat)
		fp := filepath.Join(dir, safeName+".bin")
		_ = os.MkdirAll(filepath.Dir(fp), 0o755)
		_ = os.WriteFile(fp, []byte("PURE-GO-STATIC-BINARY-"+plat), 0o755)
		assets = append(assets, ReleaseAssetFile{Platform: plat, FilePath: fp})
	}
	if err := VerifyAndPublishFiveAssets(ctx, st, "default", "rel-v1", "v1.0.0", "commit-v1", "ap-rel-100", assets); err != nil {
		t.Fatalf("5-asset release publish failed: %v", err)
	}
	stageOK, err := RecheckPublishedAssets(ctx, st, "rel-v1", assets)
	if err != nil || stageOK != "published" {
		t.Fatalf("expected clean recheck to remain published: stage=%s err=%v", stageOK, err)
	}
	// Tamper 1 byte of windows/amd64 asset -> RecheckPublishedAssets MUST trigger Auto-Yank!
	_ = os.WriteFile(assets[3].FilePath, []byte("CORRUPTED-BINARY"), 0o755)
	stageYanked, err := RecheckPublishedAssets(ctx, st, "rel-v1", assets)
	if err != nil || stageYanked != "yanked" {
		t.Fatalf("expected tampered asset recheck to auto-yank release: stage=%s err=%v", stageYanked, err)
	}
}
