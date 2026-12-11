package automation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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

	// 1. (#22-3) Direct push to main OR target_ref=refs/heads/main on leanrein/* branch MUST be blocked!
	for _, badReq := range []SCMActionRequest{
		{ProjectID: "default", TargetKind: "scm_push", BranchRef: "main", ChangedFiles: []string{"cmd/leanrein/main.go"}},
		{ProjectID: "default", TargetKind: "scm_push", BranchRef: "leanrein/x", TargetRef: "refs/heads/main", ChangedFiles: []string{"cmd/leanrein/main.go"}},
		{ProjectID: "default", TargetKind: "scm_push", BranchRef: "leanrein/x", TargetRef: "leanrein/other", ChangedFiles: []string{"cmd/leanrein/main.go"}},
		{ProjectID: "default", TargetKind: "scm_push", BranchRef: "leanrein/x", TargetRef: "refs/tags/v1.0.4", ChangedFiles: []string{"cmd/leanrein/main.go"}},
	} {
		if _, err := ValidateAndRecordSCM(ctx, st, badReq); !errors.Is(err, ErrProtectedBranch) {
			t.Fatalf("expected ErrProtectedBranch for (%s -> %s), got %v", badReq.BranchRef, badReq.TargetRef, err)
		}
	}

	// 2. (#22-1 & #22-2) Path normalization & expanded trust_core.paths (case-insensitive, leading slash, backslash, .., workflows, scripts, go.mod, internal/store)
	protectedVariants := []string{
		"spec/LeanRein/BudgetLedger.lean",
		"Spec/LeanRein/ApprovalAcl.lean",
		"db/schema.sql",
		"ci/trust_core.paths",
		"CI/gates_manifest.json",
		"/ci/gates_manifest.json",
		`ci\gates_manifest.json`,
		"a/../ci/gates_manifest.json",
		".github/workflows/gates.yml",
		"scripts/check_go_gates.sh",
		"go.mod",
		"go.sum",
		"internal/store/store.go",
		"internal/principal/risk.go",
		"internal/automation/scm_proxy.go",
		"internal/tools/sandbox.go",
		"internal/run/control.go", "internal/api/auth.go", "internal/capability/keychain.go",
		"web/app.js", "web/index.html",
		"CODEOWNERS",
	}
	for _, coreFile := range protectedVariants {
		if !IsTrustCorePath(coreFile) {
			t.Fatalf("SECURITY BREACH (#22): expected %q to match IsTrustCorePath", coreFile)
		}
		if _, err := ValidateAndRecordSCM(ctx, st, SCMActionRequest{
			ProjectID: "default", TargetKind: "scm_pr", BranchRef: "leanrein/fix-1", ChangedFiles: []string{coreFile},
		}); !errors.Is(err, ErrTrustCoreProtected) {
			t.Fatalf("SECURITY BREACH (#22): expected ErrTrustCoreProtected for %q, got %v", coreFile, err)
		}
	}

	// 3. Open PR cap (max_open_agent_prs = 3): PRs 1, 2, 3 succeed; PR 4 blocked!
	for i := 1; i <= 3; i++ {
		if _, err := ValidateAndRecordSCM(ctx, st, SCMActionRequest{
			ProjectID: "default", TargetKind: "scm_pr", BranchRef: "leanrein/feat", TargetRef: "main",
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

	// Pair hardware biometric device (visual_diff_capable=true)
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
	approveBiometric := func(apprID string, scope principal.ActionScope, effect principal.SideEffectClass, target, argsHash string, risk int) {
		t.Helper()
		if err := st.CreatePendingApproval(ctx, store.PendingApprovalReq{
			ApprovalID: apprID, ProjectID: "default", RequestedBy: "system:core",
			ActionScope: scope, ToolName: string(scope), SideEffectClass: effect,
			TargetResource: target, CanonicalArgsHash: argsHash, CommandPreview: target, RiskScoreBps: risk,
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
		dispSHA := cp.SummarySHA256
		if i := strings.LastIndex(argsHash, ":"); i > 0 && i+1 < len(argsHash) {
			dispSHA = argsHash[i+1:]
		}
		if _, err := st.ApproveWithDeviceProof(ctx, apprID, "human:owner", "dev-bio", cp.ChallengeID, nil, &store.WebAuthnAssertion{
			RPID: "localhost", ExpectedOrigin: "http://localhost:8420", HardwareAttested: true, AuthenticatorData: ad, ClientDataJSON: cd, Signature: sig, DisplayedDiffSHA: dispSHA,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// 4. (#9 & #22-4) Real Git repo diff inspection, diff-bound 1-time trust_core_override consumption & head update invalidation!
	gitDir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		c := exec.Command("git", args...)
		c.Dir = gitDir
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, out)
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.email", "test@leanrein.local")
	runGit("config", "user.name", "LeanRein Test")
	_ = os.MkdirAll(filepath.Join(gitDir, "ci"), 0o755)
	_ = os.WriteFile(filepath.Join(gitDir, "README.md"), []byte("# v1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(gitDir, "ci", "gates_manifest.json"), []byte(`{"v":1}`+"\n"), 0o644)
	runGit("add", "-A")
	runGit("commit", "-m", "base")

	runGit("checkout", "-b", "leanrein/core-patch")
	_ = os.WriteFile(filepath.Join(gitDir, "ci", "gates_manifest.json"), []byte(`{"v":2}`+"\n"), 0o644)
	runGit("add", "-A")
	runGit("commit", "-m", "touch trust core")

	// (4a) Lying client omits `ci/gates_manifest.json` from ChangedFiles -> Git diff inspection MUST still catch it!
	if _, err := ValidateAndRecordSCM(ctx, st, SCMActionRequest{
		ProjectID: "default", RepoDir: gitDir, BaseRef: "main", HeadRef: "leanrein/core-patch",
		TargetKind: "scm_push", BranchRef: "leanrein/core-patch",
		ChangedFiles: []string{"README.md"},
	}); !errors.Is(err, ErrTrustCoreProtected) {
		t.Fatalf("SECURITY BREACH (#9): lying ChangedFiles bypassed Git diff inspection: %v", err)
	}

	// (4b) Approve exact (baseSHA..headSHA:diffSHA256) override -> succeeds ONCE, then 2nd reuse MUST fail (#22-4)!
	baseSHA, headSHA, _, diffSHA, err := InspectGitDiff(ctx, gitDir, "main", "leanrein/core-patch")
	if err != nil {
		t.Fatal(err)
	}
	overrideHash := ComputeSCMOverrideArgsHash(baseSHA, headSHA, diffSHA)
	approveBiometric("ap-tc-git1", principal.ScopeTrustCoreOverride, principal.EffectDestructive, "ci/gates_manifest.json", overrideHash, 9500)

	if _, err := ValidateAndRecordSCM(ctx, st, SCMActionRequest{
		ProjectID: "default", RepoDir: gitDir, BaseRef: "main", HeadRef: "leanrein/core-patch",
		TargetKind: "scm_push", BranchRef: "leanrein/core-patch",
		TrustCoreApprovalID: "ap-tc-git1",
	}); err != nil {
		t.Fatalf("expected diff-bound trust_core_override to succeed once: %v", err)
	}
	if _, err := ValidateAndRecordSCM(ctx, st, SCMActionRequest{
		ProjectID: "default", RepoDir: gitDir, BaseRef: "main", HeadRef: "leanrein/core-patch",
		TargetKind: "scm_push", BranchRef: "leanrein/core-patch",
		TrustCoreApprovalID: "ap-tc-git1",
	}); !errors.Is(err, ErrTrustCoreProtected) {
		t.Fatalf("SECURITY BREACH (#22-4): consumed trust_core_override reused for a 2nd effect: %v", err)
	}

	// (4c) Approve override for headSHA_1, then push an extra commit changing headSHA_2 -> override MUST fail (#9)!
	approveBiometric("ap-tc-git2", principal.ScopeTrustCoreOverride, principal.EffectDestructive, "ci/gates_manifest.json", overrideHash, 9500)
	_ = os.WriteFile(filepath.Join(gitDir, "README.md"), []byte("# sneaky extra commit after approval\n"), 0o644)
	runGit("add", "-A")
	runGit("commit", "-m", "post-approval commit")
	if _, err := ValidateAndRecordSCM(ctx, st, SCMActionRequest{
		ProjectID: "default", RepoDir: gitDir, BaseRef: "main", HeadRef: "leanrein/core-patch",
		TargetKind: "scm_push", BranchRef: "leanrein/core-patch",
		TrustCoreApprovalID: "ap-tc-git2",
	}); !errors.Is(err, ErrTrustCoreProtected) {
		t.Fatalf("SECURITY BREACH (#9): override bound to old head_sha accepted after branch head changed: %v", err)
	}

	// 5. (#10) Merge Queue bound to exact `(pr_ref, target_ref, head_sha)`!
	if _, err := EnqueueMerge(ctx, st, "default", "main", "pr#42", "sha-42-v1"); err != nil {
		t.Fatal(err)
	}
	if _, err := EnqueueMerge(ctx, st, "default", "main", "pr#42", "sha-42-v1"); err == nil {
		t.Fatal("expected duplicate live PR in merge_queue to fail")
	}
	if err := CompleteMerge(ctx, st, "default", "pr#42", "main", "sha-42-v1"); err == nil {
		t.Fatal("expected merge without scm_merge approval to fail")
	}

	// Approve pr#42 ONLY for `main@sha-42-v1`
	approveBiometric("ap-merge-42-v1", principal.ScopeSCMMerge, principal.EffectWriteExternal, "pr#42", MergeApprovalArgsHash("main", "sha-42-v1"), 7500)

	// Attempting to complete merge with a different head_sha (`sha-42-v2`) or target_ref (`release`) MUST fail!
	if err := CompleteMerge(ctx, st, "default", "pr#42", "main", "sha-42-v2"); err == nil {
		t.Fatal("SECURITY BREACH (#10): CompleteMerge succeeded with unapproved head_sha!")
	}
	// If the queued row's head_sha advances to sha-42-v2, completing merge MUST fail SQLite trigger until sha-42-v2 is approved!
	if err := st.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, e := tx.ExecContext(ctx, "UPDATE merge_queue SET head_sha = 'sha-42-v2' WHERE project_id = 'default' AND pr_ref = 'pr#42'")
		return e
	}); err != nil {
		t.Fatal(err)
	}
	if err := CompleteMerge(ctx, st, "default", "pr#42", "main", "sha-42-v2"); err == nil {
		t.Fatal("SECURITY BREACH (#10): SQLite trigger allowed merging updated head_sha sha-42-v2 under old sha-42-v1 approval!")
	}
	// Re-approve for `main@sha-42-v2` -> now CompleteMerge succeeds!
	approveBiometric("ap-merge-42-v2", principal.ScopeSCMMerge, principal.EffectWriteExternal, "pr#42", MergeApprovalArgsHash("main", "sha-42-v2"), 7500)
	if err := CompleteMerge(ctx, st, "default", "pr#42", "main", "sha-42-v2"); err != nil {
		t.Fatalf("expected merge bound to main@sha-42-v2 to complete: %v", err)
	}

	// 6. (#24-3) Flood-count query error MUST fail closed (test with closed Store DB)
	closedSt, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	_ = closedSt.Close()
	if _, err := ValidateAndRecordSCM(ctx, closedSt, SCMActionRequest{
		ProjectID: "default", TargetKind: "scm_issue", ChangedFiles: []string{"README.md"},
	}); err == nil {
		t.Fatal("expected ValidateAndRecordSCM to fail closed when DB query errors (#24-3)")
	}

	// 7. 5-Asset physical binary verification & post-publish tampering Auto-Yank!
	approveBiometric("ap-rel-100", principal.ScopeSCMRelease, principal.EffectWriteExternal, "tag:v1.0.0", "h", 7500)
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
	_ = os.WriteFile(assets[3].FilePath, []byte("CORRUPTED-BINARY"), 0o755)
	stageYanked, err := RecheckPublishedAssets(ctx, st, "rel-v1", assets)
	if err != nil || stageYanked != "yanked" {
		t.Fatalf("expected tampered asset recheck to auto-yank release: stage=%s err=%v", stageYanked, err)
	}
}
