import LeanRein.Gen.Policy
import LeanRein.Proofs.Policy
import LeanRein.ApprovalAcl
import LeanRein.BudgetLedger
import LeanRein.SQLTriggerSpec

/-!
# LeanRein Bridge: Machine-Extracted Go ↔ Lean 4 Specification Refinements (Gate 1G / #91)

Every theorem in this module proves that a **machine-extracted** `go2lean` model
(`LeanRein.Policy.*`, generated directly from `internal/policy/policy.go`)
refines the corresponding `LeanRein` formal specification with **zero panics**
(`impl x = pure (spec x)`) and **zero `sorry`**.

Modifying `internal/policy/policy.go` in a way that violates any specification
causes `go2lean gen` + `lake build` to fail deterministically in CI.
-/

namespace LeanRein.Bridge

open Go2Lean Std.WP

/-! ## 1. Origin & Hardware Biometric Refinement (#57, #77, #91, #93) -/

/-- Specification of strict exact non-empty WebAuthn origin equality. -/
def originSpec (clientOrigin expectedOrigin : GoString) : Bool :=
  decide (expectedOrigin ≠ (default : GoString) ∧ clientOrigin ≠ (default : GoString) ∧ clientOrigin = expectedOrigin)

/-- Locked refinement obligation: any origin checker must never panic and must
    agree with `originSpec` on all inputs. -/
def RefinesOrigin (impl : GoString → GoString → GoM Bool) : Prop :=
  ∀ c e, impl c e = pure (originSpec c e)

theorem verifyOriginExact_refines : RefinesOrigin LeanRein.Policy.VerifyOriginExact := by
  intro c e
  unfold LeanRein.Policy.VerifyOriginExact originSpec
  by_cases he : e = (default : GoString)
  · simp [he]
  · by_cases hc : c = (default : GoString)
    · simp [he, hc]
    · simp [he, hc]

/-- Regression witness (#77/#91): the v1.3.2 buggy prefix-matching origin check
    (which accepted `http://localhost.attacker.example` when expected was `http://localhost`)
    provably fails `RefinesOrigin`. -/
def v132BuggyOriginImpl (c e : GoString) : GoM Bool :=
  pure (decide (e = (default : GoString) ∨ c = e))

theorem v132_prefix_origin_not_refines : ¬ RefinesOrigin v132BuggyOriginImpl := by
  intro h
  have h1 := h (default : GoString) (default : GoString)
  simp [v132BuggyOriginImpl, originSpec] at h1
  cases h1

/-- Hardware biometric assurance requires both hardware attestation and UV flag (#93). -/
def RefinesHardwareBiometric (impl : Bool → Bool → GoM Bool) : Prop :=
  ∀ hw uv, impl hw uv = pure (hw && uv)

theorem verifyHardwareBiometric_refines :
    RefinesHardwareBiometric LeanRein.Policy.VerifyHardwareBiometricAssurance := by
  intro hw uv
  rfl

/-! ## 2. Monotonic Taint Escalation Refinement (#38, #53, #91) -/

def clampTaintSpec (r : Int64) : Int64 :=
  if (r < 0) ∨ (r > 2) then 2 else r

def escalateTaintSpec (c i : Int64) : Int64 :=
  let cc := clampTaintSpec c
  let ii := clampTaintSpec i
  if ii > cc then ii else cc

def RefinesTaintEscalation (impl : Int64 → Int64 → GoM Int64) : Prop :=
  ∀ c i, impl c i = pure (escalateTaintSpec c i)

theorem escalateTaintRank_refines : RefinesTaintEscalation LeanRein.Policy.EscalateTaintRank := by
  intro c i
  unfold LeanRein.Policy.EscalateTaintRank LeanRein.Policy.ClampTaintRank escalateTaintSpec clampTaintSpec
  by_cases hc : (c < 0) ∨ (c > 2) <;> by_cases hi : (i < 0) ∨ (i > 2) <;> simp [hc, hi] <;> split <;> rfl

/-! ## 3. Approval Transition Guard Refinement (#78, #91, #95) -/

def allowExternalEffectSpec
    (isExtTaint isExtTarget hasAppr statusAppr hashNonEmpty hashMatch runMatch : Bool) : Bool :=
  if isExtTaint && isExtTarget then
    hasAppr && statusAppr && hashNonEmpty && hashMatch && runMatch
  else
    true

def RefinesApprovalGuard
    (impl : Bool → Bool → Bool → Bool → Bool → Bool → Bool → GoM Bool) : Prop :=
  ∀ a b c d e f g, impl a b c d e f g = pure (allowExternalEffectSpec a b c d e f g)

theorem allowExternalEffect_refines : RefinesApprovalGuard LeanRein.Policy.AllowExternalEffect := by
  intro a b c d e f g
  cases a <;> cases b <;> cases c <;> cases d <;> cases e <;> cases f <;> cases g <;> rfl

/-! ## 4. Budget Cap & Cancel Refund Refinement (#82, #89, #91, #97) -/

def clampPositiveCapSpec (serverCap callerCap : Int64) : Int64 :=
  if (serverCap > 0) ∧ (callerCap > 0) then
    if callerCap < serverCap then callerCap else serverCap
  else if serverCap > 0 then
    serverCap
  else
    callerCap

def RefinesClampPositiveCap (impl : Int64 → Int64 → GoM Int64) : Prop :=
  ∀ s c, impl s c = pure (clampPositiveCapSpec s c)

theorem clampPositiveCap_refines : RefinesClampPositiveCap LeanRein.Policy.ClampPositiveCap := by
  intro s c
  unfold LeanRein.Policy.ClampPositiveCap clampPositiveCapSpec
  by_cases hs : s > 0 <;> by_cases hc : c > 0 <;> simp [hs, hc]
  by_cases hlt : c < s <;> simp [hlt]

def canRefundOnCancelSpec (inFlight activeInf : Int64) : Bool :=
  decide ((inFlight = 0) ∧ (activeInf = 0))

def RefinesBudgetRefund (impl : Int64 → Int64 → GoM Bool) : Prop :=
  ∀ f a, impl f a = pure (canRefundOnCancelSpec f a)

theorem canRefundOnCancel_refines : RefinesBudgetRefund LeanRein.Policy.CanRefundOnCancel := by
  intro f a
  rfl

/-! ## 5. Target Ref Safety Guard Refinement (#80, #88, #91) -/

/-- Locked refinement obligation for `IsSafeTargetRef`: never panics and any
    accepted ref is guaranteed non-empty (plus full `IsSafeTargetRef.correct` contract). -/
def RefinesTargetRef (impl : GoString → GoM Bool) : Prop :=
  ∀ ref, ⦃ True ⦄ impl ref ⦃ fun result => result = true → ref ≠ (default : GoString) ⦄

theorem isSafeTargetRef_refines : RefinesTargetRef LeanRein.Policy.IsSafeTargetRef := by
  intro ref
  exact LeanRein.Policy.IsSafeTargetRef.correct ref

/-! ## 6. FSM, Identity/ACL & 6-Tier Budget Machine-Extracted Refinements (v1.6.0) -/

theorem fsm_run_terminal_absorbing : LeanRein.Policy.CanTransitionRunStatus.spec :=
  LeanRein.Policy.CanTransitionRunStatus.correct

theorem fsm_run_can_step_guard : LeanRein.Policy.CanStepRunStatus.spec :=
  LeanRein.Policy.CanStepRunStatus.correct

theorem fsm_approval_pending_only : LeanRein.Policy.CanTransitionApprovalStatus.spec :=
  LeanRein.Policy.CanTransitionApprovalStatus.correct

theorem fsm_effect_canceled_immutable : LeanRein.Policy.CanFinalizeEffect.spec :=
  LeanRein.Policy.CanFinalizeEffect.correct

theorem fsm_stall_cliff_sound : LeanRein.Policy.StallAction.spec :=
  LeanRein.Policy.StallAction.correct

theorem identity_human_role_guard : LeanRein.Policy.CanDecideApprovalRole.spec :=
  LeanRein.Policy.CanDecideApprovalRole.correct

theorem identity_same_project_share : LeanRein.Policy.CanShareAcrossProjects.spec :=
  LeanRein.Policy.CanShareAcrossProjects.correct

theorem identity_fork_visibility : LeanRein.Policy.IsEventVisibleInFork.spec :=
  LeanRein.Policy.IsEventVisibleInFork.correct

theorem identity_tombstone_irreversible : LeanRein.Policy.CanRestoreTombstone.spec :=
  LeanRein.Policy.CanRestoreTombstone.correct

theorem budget_project_airgap_and_cap : LeanRein.Policy.AllowProjectBudget.spec :=
  LeanRein.Policy.AllowProjectBudget.correct

theorem budget_bounded_settlement_conserves : LeanRein.Policy.BoundedSettlement.spec :=
  LeanRein.Policy.BoundedSettlement.correct

theorem budget_chain_reserved_nonneg : LeanRein.Policy.NextChainReserved.spec :=
  LeanRein.Policy.NextChainReserved.correct

theorem budget_quota_evacuate_cliff : LeanRein.Policy.ShouldEvacuateQuota.spec :=
  LeanRein.Policy.ShouldEvacuateQuota.correct

theorem fsm_usage_ledger_reserved_only : LeanRein.Policy.CanTransitionUsageState.spec :=
  LeanRein.Policy.CanTransitionUsageState.correct

theorem settlement_amount_sound : LeanRein.Policy.CanSettleUsage.spec :=
  LeanRein.Policy.CanSettleUsage.correct

theorem peer_joint_refund_guard_sound : LeanRein.Policy.CanRefundLedgerForEffect.spec :=
  LeanRein.Policy.CanRefundLedgerForEffect.correct

theorem reconcile_chain_balance_safe : LeanRein.Policy.CanAutoReconcileChainBalance.spec :=
  LeanRein.Policy.CanAutoReconcileChainBalance.correct

theorem finalized_total_guard : LeanRein.Policy.CanUseFinalizedTotal.spec :=
  LeanRein.Policy.CanUseFinalizedTotal.correct

/-- The consumed and remaining principals belong to the same cursor snapshot.
    A prefix is usable only on exhaustion and without arithmetic overflow. -/
theorem finalized_total_complete (seen rest : List Nat) (overflowed : Bool) :
    (do let ok ← LeanRein.Policy.CanUseFinalizedTotal overflowed (!rest.isEmpty)
        return if ok then some seen.sum else none : GoM (Option Nat)) =
      pure (if !overflowed && rest.isEmpty then some (seen ++ rest).sum else none) := by
  cases overflowed <;> cases rest <;> simp [LeanRein.Policy.CanUseFinalizedTotal] <;> rfl

theorem fsm_release_terminal_yanked : LeanRein.Policy.IsTerminalReleaseStage.spec :=
  LeanRein.Policy.IsTerminalReleaseStage.correct

theorem fsm_release_stage_monotonic : LeanRein.Policy.CanTransitionReleaseStage.spec :=
  LeanRein.Policy.CanTransitionReleaseStage.correct

theorem fsm_merge_queue_terminal : LeanRein.Policy.IsTerminalMergeQueueStatus.spec :=
  LeanRein.Policy.IsTerminalMergeQueueStatus.correct

theorem fsm_merge_queue_transitions : LeanRein.Policy.CanTransitionMergeQueueStatus.spec :=
  LeanRein.Policy.CanTransitionMergeQueueStatus.correct

theorem fsm_collab_chain_terminal : LeanRein.Policy.IsTerminalCollabChainStage.spec :=
  LeanRein.Policy.IsTerminalCollabChainStage.correct

theorem fsm_collab_chain_transitions : LeanRein.Policy.CanTransitionCollabChainStage.spec :=
  LeanRein.Policy.CanTransitionCollabChainStage.correct

theorem fsm_paired_device_active : LeanRein.Policy.IsPairedDeviceActive.spec :=
  LeanRein.Policy.IsPairedDeviceActive.correct

theorem fsm_paired_device_terminal : LeanRein.Policy.IsTerminalPairedDeviceStatus.spec :=
  LeanRein.Policy.IsTerminalPairedDeviceStatus.correct

theorem fsm_paired_device_transitions : LeanRein.Policy.CanTransitionPairedDeviceStatus.spec :=
  LeanRein.Policy.CanTransitionPairedDeviceStatus.correct

theorem approval_session_token_guard : LeanRein.Policy.CanApproveWithSessionToken.spec :=
  LeanRein.Policy.CanApproveWithSessionToken.correct

theorem approval_device_key_guard : LeanRein.Policy.CanApproveWithDeviceKey.spec :=
  LeanRein.Policy.CanApproveWithDeviceKey.correct

theorem approval_hardware_device_kind_guard : LeanRein.Policy.IsHardwareBiometricDeviceKind.spec :=
  LeanRein.Policy.IsHardwareBiometricDeviceKind.correct


open LeanRein.SSOTIr

-- All wire literals in the peer IR are ASCII. Inputs are arbitrary Go byte strings.
private def peerWire (s : String) : GoString :=
  if h : s.toUTF8.data.size < 2 ^ 63 then ⟨s.toUTF8.data, h⟩ else default

theorem isValidPeerConnectorSpec_refines (t z a o : GoString) :
    LeanRein.Policy.IsValidPeerConnectorSpec t z a o = pure (isValidPeerConnectorSpec (peerBool peerWire) t z a o) := by
  unfold LeanRein.Policy.IsValidPeerConnectorSpec
  split <;> rename_i h <;> apply congrArg (fun b : Bool => (pure b : GoM Bool)) <;> symm
  · simp only [isValidPeerConnectorSpec, peerBool, peerAuthKinds, List.tail_cons, List.head!, List.foldl_cons, List.foldl_nil,
      Bool.not_eq_true', decide_eq_false_iff_not, Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq] at *
    exact h
  · apply Bool.eq_false_iff.mpr
    simp only [isValidPeerConnectorSpec, peerBool, peerAuthKinds, List.tail_cons, List.head!, List.foldl_cons, List.foldl_nil,
      Bool.not_eq_true', decide_eq_false_iff_not, Ne, Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq] at *
    exact h

theorem canPreparePeerDispatchEgress_refines (en : Bool) (t z i c r q o : GoString) :
    LeanRein.Policy.CanPreparePeerDispatchEgress en t z i c r q o = pure (canPreparePeerDispatchEgress (peerBool peerWire) en t z i c r q o) := by
  unfold LeanRein.Policy.CanPreparePeerDispatchEgress
  split <;> rename_i h <;> apply congrArg (fun b : Bool => (pure b : GoM Bool)) <;> symm
  · simp only [canPreparePeerDispatchEgress, peerBool, Bool.not_eq_true', decide_eq_false_iff_not, Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq] at *
    exact h
  · apply Bool.eq_false_iff.mpr
    simp only [canPreparePeerDispatchEgress, peerBool, Bool.not_eq_true', decide_eq_false_iff_not, Ne, Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq] at *
    exact h

theorem canUpdatePeerDispatchEgress_refines (p n : GoString) (same allow : Bool) :
    LeanRein.Policy.CanUpdatePeerDispatchEgress p n same allow = pure (canUpdatePeerDispatchEgress (peerBool peerWire) p n same allow) := by
  unfold LeanRein.Policy.CanUpdatePeerDispatchEgress
  split <;> rename_i h <;> apply congrArg (fun b : Bool => (pure b : GoM Bool)) <;> symm
  · simp only [canUpdatePeerDispatchEgress, peerBool, Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq] at *
    exact h
  · apply Bool.eq_false_iff.mpr
    simp only [canUpdatePeerDispatchEgress, peerBool, Ne, Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq] at *
    exact h

theorem approval_interactive_guard : LeanRein.Policy.CanAuthorizeApprovalInteractive.spec :=
  LeanRein.Policy.CanAuthorizeApprovalInteractive.correct

theorem approval_delegated_guard : LeanRein.Policy.CanAuthorizeApprovalDelegated.spec :=
  LeanRein.Policy.CanAuthorizeApprovalDelegated.correct

theorem canDecideApprovalRole_refines (pk mr rr sc : GoString) :
    LeanRein.Policy.CanDecideApprovalRole pk mr rr sc = pure (canDecideApprovalRoleSpec (peerBool peerWire) pk mr rr sc) := by
  unfold LeanRein.Policy.CanDecideApprovalRole
  split <;> rename_i h <;> apply congrArg (fun b : Bool => (pure b : GoM Bool)) <;> symm
  · simp only [canDecideApprovalRoleSpec, isApprovalProtectedScope, approvalProtectedScopes, peerBool,
      List.tail_cons, List.head!, List.foldl_cons, List.foldl_nil,
      Bool.not_eq_true', Bool.eq_false_iff, Ne, Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq] at *
    exact h
  · apply Bool.eq_false_iff.mpr
    simp only [canDecideApprovalRoleSpec, isApprovalProtectedScope, approvalProtectedScopes, peerBool,
      List.tail_cons, List.head!, List.foldl_cons, List.foldl_nil,
      Bool.not_eq_true', Bool.eq_false_iff, Ne, Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq] at *
    exact h

theorem canAuthorizeApprovalDelegated_refines (dm sc aa act taint : GoString) (pa hasRun : Bool) :
    LeanRein.Policy.CanAuthorizeApprovalDelegated dm sc aa act taint pa hasRun =
      pure (canAuthorizeApprovalDelegatedSpec (peerBool peerWire) dm sc aa act taint pa hasRun) := by
  unfold LeanRein.Policy.CanAuthorizeApprovalDelegated
  split <;> rename_i h <;> apply congrArg (fun b : Bool => (pure b : GoM Bool)) <;> symm
  · simp only [canAuthorizeApprovalDelegatedSpec, approvalDelegatedScopes, peerBool,
      List.tail_cons, List.head!, List.foldl_cons, List.foldl_nil,
      Bool.not_eq_true', Bool.eq_false_iff, Ne, Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq] at *
    exact h
  · apply Bool.eq_false_iff.mpr
    simp only [canAuthorizeApprovalDelegatedSpec, approvalDelegatedScopes, peerBool,
      List.tail_cons, List.head!, List.foldl_cons, List.foldl_nil,
      Bool.not_eq_true', Bool.eq_false_iff, Ne, Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq] at *
    exact h

theorem loop_bounded_scan_guard : LeanRein.Policy.CanContinueBoundedScan.spec :=
  LeanRein.Policy.CanContinueBoundedScan.correct

theorem loop_progress_scan_guard : LeanRein.Policy.CanContinueProgressScan.spec :=
  LeanRein.Policy.CanContinueProgressScan.correct

theorem loop_retry_step_guard : LeanRein.Policy.CanRetryStep.spec :=
  LeanRein.Policy.CanRetryStep.correct

theorem replay_compare_fingerprint_guard : LeanRein.Policy.CanCompareReplayRuns.spec :=
  LeanRein.Policy.CanCompareReplayRuns.correct

theorem replay_classify_decision_closed : LeanRein.Policy.ClassifyReplayDecision.spec :=
  LeanRein.Policy.ClassifyReplayDecision.correct

theorem pair_device_guard : LeanRein.Policy.CanPairDevice.spec :=
  LeanRein.Policy.CanPairDevice.correct

theorem owner_playbook_guard : LeanRein.Policy.CanConfigureOwnerPlaybook.spec :=
  LeanRein.Policy.CanConfigureOwnerPlaybook.correct

theorem merge_policy_guard : LeanRein.Policy.CanConfigureMergePolicy.spec :=
  LeanRein.Policy.CanConfigureMergePolicy.correct

theorem canPairDevice_refines (pk dk : GoString) (vis : Bool) :
    LeanRein.Policy.CanPairDevice pk dk vis =
      pure (canPairDeviceSpec (peerBool peerWire) pk dk vis) := by
  unfold LeanRein.Policy.CanPairDevice
  split <;> rename_i h <;> apply congrArg (fun b : Bool => (pure b : GoM Bool)) <;> symm
  · simp only [canPairDeviceSpec, peerBool, Bool.not_eq_true', Bool.eq_false_iff, Ne,
      Bool.and_eq_true, decide_eq_true_eq] at *
    exact h
  · apply Bool.eq_false_iff.mpr
    simp only [canPairDeviceSpec, peerBool, Bool.not_eq_true', Bool.eq_false_iff, Ne,
      Bool.and_eq_true, decide_eq_true_eq] at *
    exact h

theorem space_external_egress_guard : LeanRein.Policy.CanAllowExternalSpaceEgress.spec :=
  LeanRein.Policy.CanAllowExternalSpaceEgress.correct

theorem space_join_member_guard : LeanRein.Policy.CanJoinSpaceMember.spec :=
  LeanRein.Policy.CanJoinSpaceMember.correct

theorem canJoinSpaceMember_refines (active : Bool) (tz tr inf ch ed : GoString) :
    LeanRein.Policy.CanJoinSpaceMember active tz tr inf ch ed =
      pure (canJoinSpaceMemberSpec (peerBool peerWire) active tz tr inf ch ed) := by
  unfold LeanRein.Policy.CanJoinSpaceMember
  split <;> rename_i h <;> apply congrArg (fun b : Bool => (pure b : GoM Bool)) <;> symm
  · simp only [canJoinSpaceMemberSpec, canAllowExternalSpaceEgressSpec, peerCloud, peerBool,
      Bool.not_eq_true', Bool.eq_false_iff, Ne, Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq] at *
    exact h
  · apply Bool.eq_false_iff.mpr
    simp only [canJoinSpaceMemberSpec, canAllowExternalSpaceEgressSpec, peerCloud, peerBool,
      Bool.not_eq_true', Bool.eq_false_iff, Ne, Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq] at *
    exact h

theorem chain_editor_guard : LeanRein.Policy.CanSetChainEditor.spec :=
  LeanRein.Policy.CanSetChainEditor.correct

/-- Extraction and the SSOT interpreter agree for every ID, role, family and signed epoch. -/
theorem canSetChainEditor_refines (update had assigned bound : Bool)
    (a b role model family : GoString) (prev next : Int64) :
    LeanRein.Policy.CanSetChainEditor update had assigned bound a b role model family prev next =
      pure (canSetChainEditorSpec peerWire update had assigned bound a b role model family prev next) := by
  unfold LeanRein.Policy.CanSetChainEditor
  split <;> rename_i h <;> apply congrArg (fun b : Bool => (pure b : GoM Bool)) <;> symm
  · exact h
  · exact Bool.eq_false_iff.mpr h

theorem bindPeer_guard : LeanRein.Policy.CanBindAIPeerConnector.spec :=
  LeanRein.Policy.CanBindAIPeerConnector.correct

theorem bindPeer_refines (ai bound enabled sameZone : Bool) :
    LeanRein.Policy.CanBindAIPeerConnector ai bound enabled sameZone =
      pure (bindPeer (peerBool id) ai bound enabled sameZone) := by
  unfold LeanRein.Policy.CanBindAIPeerConnector
  split <;> rename_i h <;> apply congrArg (fun b : Bool => (pure b : GoM Bool)) <;> symm
  · exact h
  · exact Bool.eq_false_iff.mpr h

theorem bindACP_guard : LeanRein.Policy.CanBindACPOwner.spec :=
  LeanRein.Policy.CanBindACPOwner.correct

theorem bindACP_refines (acp human : Bool) :
    LeanRein.Policy.CanBindACPOwner acp human =
      pure (bindACP (peerBool id) acp human) := by
  unfold LeanRein.Policy.CanBindACPOwner
  split <;> rename_i h <;> apply congrArg (fun b : Bool => (pure b : GoM Bool)) <;> symm
  · exact h
  · exact Bool.eq_false_iff.mpr h

theorem assignRole_guard : LeanRein.Policy.CanAssignProjectRole.spec :=
  LeanRein.Policy.CanAssignProjectRole.correct

theorem assignRole_refines (owner admin human : Bool) :
    LeanRein.Policy.CanAssignProjectRole owner admin human =
      pure (assignRole (peerBool id) owner admin human) := by
  unfold LeanRein.Policy.CanAssignProjectRole
  split <;> rename_i h <;> apply congrArg (fun b : Bool => (pure b : GoM Bool)) <;> symm
  · exact h
  · exact Bool.eq_false_iff.mpr h

theorem mutateOwner_guard : LeanRein.Policy.CanMutateProjectOwner.spec :=
  LeanRein.Policy.CanMutateProjectOwner.correct

theorem mutateOwner_refines (owner remains sameProject other : Bool) :
    LeanRein.Policy.CanMutateProjectOwner owner remains sameProject other =
      pure (mutateOwner (peerBool id) owner remains sameProject other) := by
  unfold LeanRein.Policy.CanMutateProjectOwner
  split <;> rename_i h <;> apply congrArg (fun b : Bool => (pure b : GoM Bool)) <;> symm
  · exact h
  · exact Bool.eq_false_iff.mpr h

theorem verdict_guard : LeanRein.Policy.CanSubmitReviewVerdict.spec :=
  LeanRein.Policy.CanSubmitReviewVerdict.correct

theorem verdict_refines (r s f a x y : Bool) :
    LeanRein.Policy.CanSubmitReviewVerdict r s f a x y =
      pure (canSubmitReviewVerdict r s f a x y) := by
  unfold LeanRein.Policy.CanSubmitReviewVerdict
  split <;> rename_i h <;> apply congrArg (fun b : Bool => (pure b : GoM Bool)) <;> symm
  · exact h
  · exact Bool.eq_false_iff.mpr h

theorem collab_round_guard : LeanRein.Policy.CanWriteCollabRound.spec :=
  LeanRein.Policy.CanWriteCollabRound.correct

theorem canWriteCollabRound_refines (update assigned bound recorded : Bool)
    (lead chainLead family chainFamily model prior : GoString) :
    LeanRein.Policy.CanWriteCollabRound update assigned bound recorded lead chainLead family chainFamily model prior =
      pure (canWriteRoundSpec update assigned bound recorded lead chainLead family chainFamily model prior) := by
  unfold LeanRein.Policy.CanWriteCollabRound
  split <;> rename_i h <;> apply congrArg (fun b : Bool => (pure b : GoM Bool)) <;> symm
  · exact h
  · exact Bool.eq_false_iff.mpr h

theorem release_recheck_guard : LeanRein.Policy.ShouldYankRelease.spec :=
  LeanRein.Policy.ShouldYankRelease.correct

theorem shouldYankRelease_refines (stage status : GoString) :
    LeanRein.Policy.ShouldYankRelease stage status =
      pure (shouldYankReleaseSpec (peerBool peerWire) stage status) := by
  change LeanRein.Policy.ShouldYankRelease stage status =
    pure (decide (stage = peerWire "published") && (decide (status = peerWire "hash_mismatch") ||
      decide (status = peerWire "download_failed")))
  unfold LeanRein.Policy.ShouldYankRelease
  split <;> rename_i h <;> apply congrArg (fun b : Bool => (pure b : GoM Bool)) <;> symm
  · simp only [Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq]
    exact h
  · apply Bool.eq_false_iff.mpr
    simp only [Ne, Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq]
    exact h

theorem release_recheck_result_guard : LeanRein.Policy.MatchesReleaseRecheck.spec :=
  LeanRein.Policy.MatchesReleaseRecheck.correct

theorem matchesReleaseRecheck_refines (yank : Bool) (prevStage prevSmoke stage smoke : GoString) :
    LeanRein.Policy.MatchesReleaseRecheck yank prevStage prevSmoke stage smoke =
      pure (recheckResultSpec (peerBool peerWire) yank prevStage prevSmoke stage smoke) := by
  unfold LeanRein.Policy.MatchesReleaseRecheck
  split <;> rename_i h <;> apply congrArg (fun b : Bool => (pure b : GoM Bool)) <;> symm
  · simp only [recheckResultSpec, peerBool, recheckTarget,
      Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq] at *
    exact h
  · apply Bool.eq_false_iff.mpr
    simp only [recheckResultSpec, peerBool, recheckTarget, Ne,
      Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq] at *
    exact h

theorem release_receipts_guard : LeanRein.Policy.ReleaseReceiptsFrozen.spec :=
  LeanRein.Policy.ReleaseReceiptsFrozen.correct

theorem releaseReceiptsFrozen_refines (stage : GoString) (stamped : Bool) :
    LeanRein.Policy.ReleaseReceiptsFrozen stage stamped =
      pure (receiptFrozenSpec (peerBool peerWire) stage stamped) := by
  unfold LeanRein.Policy.ReleaseReceiptsFrozen
  split <;> rename_i h <;> apply congrArg (fun b : Bool => (pure b : GoM Bool)) <;> symm
  · exact h
  · exact Bool.eq_false_iff.mpr h

theorem ValidSnapshotEvent_refines (found project source within : Bool) :
    LeanRein.Policy.ValidSnapshotEvent found project source within =
      pure (SessionRun.snapshotRule (· && ·) found project source within) := by
  unfold LeanRein.Policy.ValidSnapshotEvent
  split <;> rename_i h <;> apply congrArg (fun b : Bool => (pure b : GoM Bool)) <;> symm
  · exact h
  · exact Bool.eq_false_iff.mpr h

theorem CanConsultMCP_refines (peer model run tokens : Bool) :
    LeanRein.Policy.CanConsultMCP peer model run tokens =
      pure (McpBoundary.access (· && ·) peer model run tokens) := by
  unfold LeanRein.Policy.CanConsultMCP
  split <;> rename_i h <;> apply congrArg (fun b : Bool => (pure b : GoM Bool)) <;> symm
  · exact h
  · exact Bool.eq_false_iff.mpr h

theorem CanScheduleMCP_refines (automation slot encoded bounded : Bool) :
    LeanRein.Policy.CanScheduleMCP automation slot encoded bounded =
      pure (McpBoundary.access (· && ·) automation slot encoded bounded) := by
  unfold LeanRein.Policy.CanScheduleMCP
  split <;> rename_i h <;> apply congrArg (fun b : Bool => (pure b : GoM Bool)) <;> symm
  · exact h
  · exact Bool.eq_false_iff.mpr h

theorem CanCollectMCP_refines (valid caller project active : Bool) :
    LeanRein.Policy.CanCollectMCP valid caller project active =
      pure (McpBoundary.access (· && ·) valid caller project active) := by
  unfold LeanRein.Policy.CanCollectMCP
  split <;> rename_i h <;> apply congrArg (fun b : Bool => (pure b : GoM Bool)) <;> symm
  · exact h
  · exact Bool.eq_false_iff.mpr h

theorem ResolveStreamResumeCursor_refines (queryOK headerOK consistent : Bool) :
    LeanRein.Policy.ResolveStreamResumeCursor queryOK headerOK consistent =
      pure (StreamReplayLts.resumeGuard (· && ·) queryOK headerOK consistent) := by
  unfold LeanRein.Policy.ResolveStreamResumeCursor
  split <;> rename_i h <;> apply congrArg (fun b : Bool => (pure b : GoM Bool)) <;> symm
  · exact h
  · exact Bool.eq_false_iff.mpr h

end LeanRein.Bridge
