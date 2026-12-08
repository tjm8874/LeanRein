/-
  LeanRein v0.9.5 — ApprovalAcl
  Monotonic taint escalation, zero-approval-fatigue worktree isolation,
  fresh WebAuthn/hardware biometric challenge enforcement for risk >= 7500,
  delegated playbook restrictions, Cross-Family Blind Review quorum,
  and 5-target release lineage + post-publish auto-yank proofs.
-/

namespace LeanRein.ApprovalAcl

inductive TaintClass where
  | none
  | repoPinned
  | external
  deriving DecidableEq, Repr

def TaintClass.rank : TaintClass → Nat
  | .none       => 0
  | .repoPinned => 1
  | .external   => 2

def TaintClass.escalate (cur incoming : TaintClass) : TaintClass :=
  if cur.rank ≥ incoming.rank then cur else incoming

theorem taint_monotonic (cur incoming : TaintClass) :
    cur.rank ≤ (TaintClass.escalate cur incoming).rank ∧
    incoming.rank ≤ (TaintClass.escalate cur incoming).rank := by
  unfold TaintClass.escalate
  split
  · rename_i hGe
    exact ⟨Nat.le_refl _, hGe⟩
  · rename_i hNotGe
    have hLt : cur.rank < incoming.rank := Nat.lt_of_not_le hNotGe
    exact ⟨Nat.le_of_lt hLt, Nat.le_refl _⟩

inductive ActionKind where
  | readOnly
  | writeLocalWorktree
  | writeOutsideWorktree
  | outboundAllowlisted
  | outboundNew
  | scmMerge
  | scmRelease
  | trustCoreOverride
  deriving DecidableEq, Repr

def actionFloorBps : ActionKind → Nat
  | .scmMerge          => 7500
  | .scmRelease        => 7500
  | .trustCoreOverride => 9500
  | _                  => 0

def baseRiskBps : ActionKind → Nat
  | .readOnly             => 500
  | .writeLocalWorktree   => 1500
  | .writeOutsideWorktree => 4000
  | .outboundAllowlisted  => 3000
  | .outboundNew          => 6000
  | .scmMerge             => 7500
  | .scmRelease           => 7500
  | .trustCoreOverride    => 9500

def crossesBoundary : ActionKind → Bool
  | .readOnly           => false
  | .writeLocalWorktree => false
  | _                   => true

def boundaryTaintPenalty (act : ActionKind) (taint : TaintClass) : Nat :=
  if crossesBoundary act then
    match taint with
    | .none       => 0
    | .repoPinned => 1000
    | .external   => 3000
  else
    0

def computeRiskBps (act : ActionKind) (taint : TaintClass) (targetBonus : Nat) : Nat :=
  Nat.max (actionFloorBps act)
    (Nat.min 10000 (baseRiskBps act + boundaryTaintPenalty act taint + targetBonus))

theorem write_local_no_approval_fatigue (taint : TaintClass) :
    computeRiskBps .writeLocalWorktree taint 0 = 1500 ∧
    computeRiskBps .writeLocalWorktree taint 0 < 2500 := by
  cases taint <;> decide

inductive AssuranceLevel where
  | sessionToken
  | webauthnPasskey
  | hardwareBiometric
  deriving DecidableEq, Repr

def validHighRiskApproval (act : ActionKind) (riskBps : Nat)
    (assurance : AssuranceLevel) (twoPerson challengeFresh visualDiffCapable : Bool) : Bool :=
  let diffOk := if act == .trustCoreOverride then visualDiffCapable else true
  let bioOk  :=
    if decide (riskBps ≥ 7500) then
      twoPerson || ((assurance == .hardwareBiometric) && challengeFresh)
    else
      true
  diffOk && bioOk

theorem high_risk_requires_fresh_biometric_challenge
    (act : ActionKind) (riskBps : Nat) (assurance : AssuranceLevel)
    (challengeFresh visualDiff : Bool)
    (hHigh : riskBps ≥ 7500)
    (hValid : validHighRiskApproval act riskBps assurance false challengeFresh visualDiff = true) :
    assurance = .hardwareBiometric ∧ challengeFresh = true := by
  unfold validHighRiskApproval at hValid
  have hd : decide (riskBps ≥ 7500) = true := decide_eq_true hHigh
  simp [hd] at hValid
  exact hValid.2

def canAutoApproveViaPlaybook (playbookEnabled : Bool) (taint : TaintClass) (act : ActionKind) : Bool :=
  playbookEnabled &&
  (taint != .external) &&
  match act with
  | .scmMerge | .scmRelease | .trustCoreOverride => false
  | _ => true

theorem delegated_policy_blocks_external_taint_release (en : Bool) (act : ActionKind) (taint : TaintClass) :
    canAutoApproveViaPlaybook en .external act = false ∧
    canAutoApproveViaPlaybook en taint .scmRelease = false ∧
    canAutoApproveViaPlaybook en taint .scmMerge = false ∧
    canAutoApproveViaPlaybook en taint .trustCoreOverride = false := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · cases en <;> cases act <;> rfl
  · cases en <;> cases taint <;> rfl
  · cases en <;> cases taint <;> rfl
  · cases en <;> cases taint <;> rfl

structure QuorumInput where
  allRequiredResponded  : Bool
  requestChangesCount   : Nat
  openP0P1Count         : Nat
  approveCount          : Nat
  distinctFamiliesCount : Nat
  minDistinctFamilies   : Nat
  deriving DecidableEq, Repr

def quorumSatisfied (q : QuorumInput) : Bool :=
  q.allRequiredResponded &&
  (q.requestChangesCount == 0) &&
  (q.openP0P1Count == 0) &&
  decide (q.approveCount ≥ 2) &&
  decide (q.distinctFamiliesCount ≥ q.minDistinctFamilies)

theorem cross_family_quorum_sound (q : QuorumInput)
    (hQ : quorumSatisfied q = true) :
    q.allRequiredResponded = true ∧
    q.requestChangesCount = 0 ∧
    q.openP0P1Count = 0 ∧
    q.approveCount ≥ 2 ∧
    q.distinctFamiliesCount ≥ q.minDistinctFamilies := by
  unfold quorumSatisfied at hQ
  simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hQ
  exact ⟨hQ.1.1.1.1, hQ.1.1.1.2, hQ.1.1.2, hQ.1.2, hQ.2⟩

inductive ReleaseStatus where
  | draft
  | verifying
  | published
  | yanked
  deriving DecidableEq, Repr

def maxTier1BinaryBytes : Nat := 31457280 -- 30 MiB

def canPublishRelease (approvalApproved : Bool) (tagCommit mergeCommit : String)
    (smokeVerifiedTargets : Nat) (maxAssetBytes : Nat) : Bool :=
  approvalApproved &&
  (tagCommit == mergeCommit) &&
  (smokeVerifiedTargets == 5) &&
  decide (maxAssetBytes ≤ maxTier1BinaryBytes)

def applyPostReleaseRecheck (cur : ReleaseStatus) (smokePassed checksumMatch : Bool) : ReleaseStatus :=
  match cur with
  | .published => if smokePassed && checksumMatch then .published else .yanked
  | other      => other

theorem release_requires_five_smoke_and_auto_yanks
    (appr : Bool) (tagSha mergeSha : String) (targets maxBytes : Nat)
    (hPub : canPublishRelease appr tagSha mergeSha targets maxBytes = true) :
    appr = true ∧
    tagSha = mergeSha ∧
    targets = 5 ∧
    maxBytes ≤ maxTier1BinaryBytes ∧
    applyPostReleaseRecheck .published false true = .yanked ∧
    applyPostReleaseRecheck .published true false = .yanked := by
  unfold canPublishRelease at hPub
  simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hPub
  exact ⟨hPub.1.1.1, hPub.1.1.2, hPub.1.2, hPub.2, rfl, rfl⟩

end LeanRein.ApprovalAcl
