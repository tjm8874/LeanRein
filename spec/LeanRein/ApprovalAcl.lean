/-
  LeanRein v0.9.5 — ApprovalAcl
  1-to-1 closed enum types & risk arithmetic shared with SQLite (`db/schema.sql`)
  and Go (`internal/principal/risk.go`), eliminating the Lean ↔ Go abstraction gap (#23):
  - Monotonic taint escalation (`none <= repo_pinned <= external`)
  - Zero-approval-fatigue isolated-worktree `write_local` (1500 bps < 2500 bps; non-isolated + external >= 4500 bps)
  - Unconditional WebAuthn/hardware biometric 1-time challenge enforcement for risk >= 7500 (no twoPerson bypass)
  - Delegated playbook restrictions, Cross-Family Blind Review quorum, and 5-target release auto-yank proofs.
-/

namespace LeanRein.ApprovalAcl

inductive TaintClass where
  | none
  | repoPinned
  | external
  deriving DecidableEq, Repr

def TaintClass.toWire : TaintClass → String
  | .none       => "none"
  | .repoPinned => "repo_pinned"
  | .external   => "external"

def allTaintClasses : List TaintClass := [.none, .repoPinned, .external]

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

inductive ActionScope where
  | toolCall
  | channelForward
  | peerEgress
  | scmIssue
  | scmPush
  | scmPr
  | scmMerge
  | scmRelease
  | trustCoreOverride
  | memoryQuarantine
  deriving DecidableEq, Repr

def ActionScope.toWire : ActionScope → String
  | .toolCall          => "tool_call"
  | .channelForward    => "channel_forward"
  | .peerEgress        => "peer_egress"
  | .scmIssue          => "scm_issue"
  | .scmPush           => "scm_push"
  | .scmPr             => "scm_pr"
  | .scmMerge          => "scm_merge"
  | .scmRelease        => "scm_release"
  | .trustCoreOverride => "trust_core_override"
  | .memoryQuarantine  => "memory_quarantine"

def allActionScopes : List ActionScope :=
  [ .toolCall, .channelForward, .peerEgress, .scmIssue, .scmPush
  , .scmPr, .scmMerge, .scmRelease, .trustCoreOverride, .memoryQuarantine ]

inductive SideEffectClass where
  | read
  | writeLocal
  | writeExternal
  | destructive
  deriving DecidableEq, Repr

def SideEffectClass.toWire : SideEffectClass → String
  | .read          => "read"
  | .writeLocal    => "write_local"
  | .writeExternal => "write_external"
  | .destructive   => "destructive"

def allSideEffects : List SideEffectClass := [.read, .writeLocal, .writeExternal, .destructive]

def actionFloorBps : ActionScope → Nat
  | .scmMerge          => 7500
  | .scmRelease        => 7500
  | .trustCoreOverride => 9500
  | _                  => 0

def baseEffectBps : SideEffectClass → Nat
  | .read          => 0
  | .writeLocal    => 1500
  | .writeExternal => 4500
  | .destructive   => 7500

def crossesBoundary (effect : SideEffectClass) (isolatedWorktree : Bool) : Bool :=
  !(effect == .read || (effect == .writeLocal && isolatedWorktree))

def boundaryTaintPenalty (effect : SideEffectClass) (taint : TaintClass) (isolatedWorktree : Bool) : Nat :=
  if crossesBoundary effect isolatedWorktree then
    match taint with
    | .none       => 0
    | .repoPinned => 1500
    | .external   => 3000
  else
    0

def sensitiveBonusBps (scope : ActionScope) (sensitiveTarget : Bool) : Nat :=
  if sensitiveTarget || scope == .trustCoreOverride || scope == .scmRelease || scope == .channelForward then
    2500
  else
    0

def computeRiskBps (scope : ActionScope) (effect : SideEffectClass) (taint : TaintClass)
    (isolatedWorktree sensitiveTarget : Bool) : Nat :=
  Nat.max (actionFloorBps scope)
    (Nat.min 10000 (baseEffectBps effect + boundaryTaintPenalty effect taint isolatedWorktree + sensitiveBonusBps scope sensitiveTarget))

theorem write_local_no_approval_fatigue (taint : TaintClass) :
    computeRiskBps .toolCall .writeLocal taint true false = 1500 ∧
    computeRiskBps .toolCall .writeLocal taint true false < 2500 ∧
    computeRiskBps .toolCall .writeLocal .external false false = 4500 := by
  cases taint <;> decide

inductive AssuranceLevel where
  | sessionToken
  | deviceKey
  | hardwareBiometric
  | hardwareBiometricVisualDiff
  deriving DecidableEq, Repr

def AssuranceLevel.isHardwareBiometric : AssuranceLevel → Bool
  | .hardwareBiometric           => true
  | .hardwareBiometricVisualDiff => true
  | _                            => false

def validHighRiskApproval (scope : ActionScope) (riskBps : Nat)
    (assurance : AssuranceLevel) (challengeFresh visualDiffCapable : Bool) : Bool :=
  let diffOk :=
    if scope == .trustCoreOverride then
      (assurance == .hardwareBiometricVisualDiff) && visualDiffCapable && challengeFresh
    else
      true
  let bioOk :=
    if decide (riskBps ≥ 7500) then
      assurance.isHardwareBiometric && challengeFresh
    else
      true
  diffOk && bioOk

theorem high_risk_requires_fresh_biometric_challenge
    (scope : ActionScope) (riskBps : Nat) (assurance : AssuranceLevel)
    (challengeFresh visualDiff : Bool)
    (hHigh : riskBps ≥ 7500)
    (hValid : validHighRiskApproval scope riskBps assurance challengeFresh visualDiff = true) :
    assurance.isHardwareBiometric = true ∧ challengeFresh = true := by
  unfold validHighRiskApproval at hValid
  have hd : decide (riskBps ≥ 7500) = true := decide_eq_true hHigh
  simp [hd] at hValid
  exact hValid.2

def canAutoApproveViaPlaybook (playbookEnabled : Bool) (taint : TaintClass) (scope : ActionScope) : Bool :=
  playbookEnabled &&
  (taint != .external) &&
  match scope with
  | .scmMerge | .scmRelease | .trustCoreOverride => false
  | _ => true

theorem delegated_policy_blocks_external_taint_release (en : Bool) (scope : ActionScope) (taint : TaintClass) :
    canAutoApproveViaPlaybook en .external scope = false ∧
    canAutoApproveViaPlaybook en taint .scmRelease = false ∧
    canAutoApproveViaPlaybook en taint .scmMerge = false ∧
    canAutoApproveViaPlaybook en taint .trustCoreOverride = false := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · cases en <;> cases scope <;> rfl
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

-- (#34, #38) Memory write & IFC taint join monotonicity: DB taint > none can never produce clean
def isCleanMemoryWrite (dbRunTaint inputTaint : TaintClass) : Bool :=
  TaintClass.escalate dbRunTaint inputTaint == TaintClass.none

theorem memory_write_taint_join_monotone (db1 db2 in1 in2 : TaintClass)
    (hDb : db1.rank ≤ db2.rank) (hIn : in1.rank ≤ in2.rank) :
    (TaintClass.escalate db1 in1).rank ≤ (TaintClass.escalate db2 in2).rank ∧
    (db1 ≠ .none → isCleanMemoryWrite db1 in1 = false) := by
  constructor
  · cases db1 <;> cases db2 <;> cases in1 <;> cases in2 <;> simp [TaintClass.rank, TaintClass.escalate] at hDb hIn ⊢
  · intro hNe
    cases db1 <;> cases in1 <;> simp [isCleanMemoryWrite, TaintClass.escalate, TaintClass.rank] at hNe ⊢

end LeanRein.ApprovalAcl
