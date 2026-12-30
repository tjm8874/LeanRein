/-
Proofs of the contracts in Policy.

go2lean made this file. `go2lean gen` adds a proof for each new
function; it does not change the proofs that are here.
-/
import LeanRein.Gen.Policy
import LeanRein.SSOTIr

open Go2Lean Std.WP

namespace LeanRein.Policy

theorem VerifyOriginExact.correct : VerifyOriginExact.spec := by
  intro clientOrigin expectedOrigin
  go_verify [VerifyOriginExact]
go_spec VerifyOriginExact.correct

theorem VerifyHardwareBiometricAssurance.correct : VerifyHardwareBiometricAssurance.spec := by
  intro hardwareAttested uvFlag
  go_verify [VerifyHardwareBiometricAssurance]
go_spec VerifyHardwareBiometricAssurance.correct

theorem ClampTaintRank.correct : ClampTaintRank.spec := by
  intro rank
  go_verify [ClampTaintRank]
go_spec ClampTaintRank.correct

theorem EscalateTaintRank.correct : EscalateTaintRank.spec := by
  intro currentRank incomingRank
  go_verify [EscalateTaintRank]
go_spec EscalateTaintRank.correct

theorem AllowExternalEffect.correct : AllowExternalEffect.spec := by
  intro isExternalTaint isExternalTarget hasApproval statusApproved hashNonEmpty hashMatches runIDMatches
  go_verify [AllowExternalEffect]
go_spec AllowExternalEffect.correct

theorem ClampPositiveCap.correct : ClampPositiveCap.spec := by
  intro serverCap callerCap
  go_verify [ClampPositiveCap]
go_spec ClampPositiveCap.correct

theorem CanRefundOnCancel.correct : CanRefundOnCancel.spec := by
  intro inFlightEffects activeInferenceCalls
  go_verify [CanRefundOnCancel]
go_spec CanRefundOnCancel.correct

theorem IsSafeTargetRef.correct : IsSafeTargetRef.spec := by
  intro ref
  go_verify [IsSafeTargetRef]
go_spec IsSafeTargetRef.correct

theorem AllowProjectBudget.correct : AllowProjectBudget.spec := by
  intro dbProjCap used req
  go_verify [AllowProjectBudget]
go_spec AllowProjectBudget.correct

theorem BoundedSettlement.correct : BoundedSettlement.spec := by
  intro ledgerState reserved reported
  vcgen [BoundedSettlement]
  all_goals try go_auto
  case vc4 =>
    rename_i h1 h2
    rw [h1] at h2
    exact absurd h2 (by decide)
go_spec BoundedSettlement.correct

theorem NextChainReserved.correct : NextChainReserved.spec := by
  intro currentReserved released
  go_verify [NextChainReserved]
go_spec NextChainReserved.correct

theorem ShouldEvacuateQuota.correct : ShouldEvacuateQuota.spec := by
  intro usedPct
  go_verify [ShouldEvacuateQuota]
go_spec ShouldEvacuateQuota.correct

theorem IsTerminalRunStatus.correct : IsTerminalRunStatus.spec := by
  intro status
  go_verify [IsTerminalRunStatus]
go_spec IsTerminalRunStatus.correct

theorem CanTransitionRunStatus.correct : CanTransitionRunStatus.spec := by
  intro «from» to
  vcgen [CanTransitionRunStatus]
  all_goals try go_auto
  all_goals (
    try (rcases ‹_ ∨ _› with h | h <;> try (rcases h with h | h) <;> try (rcases h with h | h))
    all_goals (simp_all [GoString.ofList, GoString.mk.injEq]; try decide)
  )
go_spec CanTransitionRunStatus.correct

theorem CanTransitionApprovalStatus.correct : CanTransitionApprovalStatus.spec := by
  intro «from» to
  go_verify [CanTransitionApprovalStatus]
go_spec CanTransitionApprovalStatus.correct

theorem CanFinalizeEffect.correct : CanFinalizeEffect.spec := by
  intro currentStatus targetStatus
  vcgen [CanFinalizeEffect]
  all_goals try go_auto
  all_goals (rcases ‹_› with h | h <;> try (rcases h with h | h) <;> simp_all [GoString.ofList] <;> decide)
go_spec CanFinalizeEffect.correct

theorem StallAction.correct : StallAction.spec := by
  intro stallCount
  go_verify [StallAction]
go_spec StallAction.correct

theorem CanDecideApprovalRole.correct : CanDecideApprovalRole.spec := by
  intro principalKind memberRole requiredRole actionScope
  go_verify [CanDecideApprovalRole]
go_spec CanDecideApprovalRole.correct

theorem CanShareAcrossProjects.correct : CanShareAcrossProjects.spec := by
  intro srcProjectID dstProjectID
  go_verify [CanShareAcrossProjects]
go_spec CanShareAcrossProjects.correct

theorem IsEventVisibleInFork.correct : IsEventVisibleInFork.spec := by
  intro eventSeq maxVisibleSeq
  go_verify [IsEventVisibleInFork]
go_spec IsEventVisibleInFork.correct

theorem CanRestoreTombstone.correct : CanRestoreTombstone.spec := by
  intro currentlyTombstoned
  go_verify [CanRestoreTombstone]
go_spec CanRestoreTombstone.correct

theorem CanStepRunStatus.correct : CanStepRunStatus.spec := by
  intro status
  vcgen [CanStepRunStatus]
  all_goals try go_auto
  all_goals (
    rcases ‹_ ∨ _› with h | h <;> try (rcases h with h | h) <;> try (rcases h with h | h)
    all_goals simp_all [GoString.ofList, GoString.mk.injEq]
  )
go_spec CanStepRunStatus.correct

theorem CanTransitionUsageState.correct : CanTransitionUsageState.spec := by
  intro «from» to
  go_verify [CanTransitionUsageState]
go_spec CanTransitionUsageState.correct

theorem CanSettleUsage.correct : CanSettleUsage.spec := by
  intro reserved paid state
  go_verify [CanSettleUsage]
  all_goals grind
go_spec CanSettleUsage.correct

theorem CanRefundLedgerForEffect.correct : CanRefundLedgerForEffect.spec := by
  intro effectStatus
  go_verify [CanRefundLedgerForEffect]
go_spec CanRefundLedgerForEffect.correct

theorem CanAutoReconcileChainBalance.correct : CanAutoReconcileChainBalance.spec := by
  intro finalizedCnt beforeRes beforeSpent ledgerRes ledgerSettled ledgerFinalizedRes
  go_verify [CanAutoReconcileChainBalance]
go_spec CanAutoReconcileChainBalance.correct

theorem CanUseFinalizedTotal.correct : CanUseFinalizedTotal.spec := by
  intro overflowed hasMore
  go_verify [CanUseFinalizedTotal]
go_spec CanUseFinalizedTotal.correct

theorem IsTerminalReleaseStage.correct : IsTerminalReleaseStage.spec := by
  intro stage
  go_verify [IsTerminalReleaseStage]
go_spec IsTerminalReleaseStage.correct

theorem CanTransitionReleaseStage.correct : CanTransitionReleaseStage.spec := by
  intro «from» to
  vcgen [CanTransitionReleaseStage]
  all_goals try go_auto
  all_goals (simp_all [GoString.ofList, GoString.mk.injEq]; try decide)
go_spec CanTransitionReleaseStage.correct

theorem IsTerminalMergeQueueStatus.correct : IsTerminalMergeQueueStatus.spec := by
  intro status
  go_verify [IsTerminalMergeQueueStatus]
go_spec IsTerminalMergeQueueStatus.correct

theorem CanTransitionMergeQueueStatus.correct : CanTransitionMergeQueueStatus.spec := by
  intro «from» to
  vcgen [CanTransitionMergeQueueStatus]
  all_goals try go_auto
  all_goals (
    try (rcases ‹_ ∨ _› with h | h)
    all_goals (simp_all [GoString.ofList, GoString.mk.injEq]; try decide)
  )
go_spec CanTransitionMergeQueueStatus.correct

theorem IsTerminalCollabChainStage.correct : IsTerminalCollabChainStage.spec := by
  intro stage
  go_verify [IsTerminalCollabChainStage]
go_spec IsTerminalCollabChainStage.correct

theorem CanTransitionCollabChainStage.correct : CanTransitionCollabChainStage.spec := by
  intro «from» to
  vcgen [CanTransitionCollabChainStage]
  all_goals try go_auto
  all_goals (
    try (rcases ‹_ ∨ _› with h | h <;> try (rcases h with h | h) <;> try (rcases h with h | h) <;> try (rcases h with h | h))
    all_goals (simp_all [GoString.ofList, GoString.mk.injEq]; try decide)
  )
go_spec CanTransitionCollabChainStage.correct

theorem IsPairedDeviceActive.correct : IsPairedDeviceActive.spec := by
  intro status
  go_verify [IsPairedDeviceActive]
go_spec IsPairedDeviceActive.correct

theorem IsTerminalPairedDeviceStatus.correct : IsTerminalPairedDeviceStatus.spec := by
  intro status
  go_verify [IsTerminalPairedDeviceStatus]
go_spec IsTerminalPairedDeviceStatus.correct

theorem CanTransitionPairedDeviceStatus.correct : CanTransitionPairedDeviceStatus.spec := by
  intro «from» to
  go_verify [CanTransitionPairedDeviceStatus]
go_spec CanTransitionPairedDeviceStatus.correct

theorem CanApproveWithSessionToken.correct : CanApproveWithSessionToken.spec := by
  intro riskBps scope
  go_verify [CanApproveWithSessionToken]
go_spec CanApproveWithSessionToken.correct

theorem CanApproveWithDeviceKey.correct : CanApproveWithDeviceKey.spec := by
  intro riskBps scope
  go_verify [CanApproveWithDeviceKey]
go_spec CanApproveWithDeviceKey.correct

theorem IsHardwareBiometricDeviceKind.correct : IsHardwareBiometricDeviceKind.spec := by
  intro deviceKind bioCap visCap
  go_verify [IsHardwareBiometricDeviceKind]
go_spec IsHardwareBiometricDeviceKind.correct

theorem CanResumeParkedRun.correct : CanResumeParkedRun.spec := by
  intro waiting agentControl supplied sameRequest approved
  go_verify [CanResumeParkedRun]
go_spec CanResumeParkedRun.correct

theorem CanRecordCanary.correct : CanRecordCanary.spec := by
  intro admin nonnegative withinScale
  go_verify [CanRecordCanary]
go_spec CanRecordCanary.correct

theorem CanReturnToolArtifact.correct : CanReturnToolArtifact.spec := by
  intro readOK sizeOK digestOK
  go_verify [CanReturnToolArtifact]
go_spec CanReturnToolArtifact.correct

theorem IsValidPeerConnectorSpec.correct : IsValidPeerConnectorSpec.spec := by
  intro transport zone auth owner
  go_verify [IsValidPeerConnectorSpec]
go_spec IsValidPeerConnectorSpec.correct

theorem CanPreparePeerDispatchEgress.correct : CanPreparePeerDispatchEgress.spec := by
  intro enabled transport zone inference channel runID requester owner
  go_verify [CanPreparePeerDispatchEgress]
go_spec CanPreparePeerDispatchEgress.correct

theorem CanUpdatePeerDispatchEgress.correct : CanUpdatePeerDispatchEgress.spec := by
  intro prev next unchanged eligible
  go_verify [CanUpdatePeerDispatchEgress]
go_spec CanUpdatePeerDispatchEgress.correct


open LeanRein.SSOTIr

theorem peer_cloud_both_axes (t i c run requester owner : String) (enabled : Bool)
    (h : canPreparePeerDispatchEgress (peerBool id) enabled t "external_cloud" i c run requester owner = true) :
    i = "cloud_allowed" ∧ (c = "allowlisted" ∨ c = "standard") := by
  simp [canPreparePeerDispatchEgress, peerBool, peerCloud] at h
  exact h.2.1

theorem peer_disabled_denied (t z i c run requester owner : String) :
    canPreparePeerDispatchEgress (peerBool id) false t z i c run requester owner = false := by
  rfl

theorem peer_acp_requires_owner (z i c run requester owner : String) (enabled : Bool)
    (h : canPreparePeerDispatchEgress (peerBool id) enabled "official_harness_acp" z i c run requester owner = true) :
    run ≠ "" ∧ owner ≠ "" ∧ requester = owner := by
  simp [canPreparePeerDispatchEgress, peerBool, peerCloud] at h
  exact h.2.2

theorem peer_update_preserves_binding (prev next : String) (same eligible : Bool)
    (h : canUpdatePeerDispatchEgress (peerBool id) prev next same eligible = true) : same = true := by
  exact (Bool.and_eq_true_iff.mp h).1

theorem peer_settlement_after_revocation :
    canUpdatePeerDispatchEgress (peerBool id) "dispatched_unknown" "confirmed" true false = true ∧
    canUpdatePeerDispatchEgress (peerBool id) "prepared" "dispatched_unknown" true false = false := by
  decide

theorem CanAuthorizeApprovalInteractive.correct : CanAuthorizeApprovalInteractive.spec := by
  intro status decisionMode actionScope authAssurance riskBps deviceOwned bioCap visCap proofLen challengeValid
  go_verify [CanAuthorizeApprovalInteractive]
go_spec CanAuthorizeApprovalInteractive.correct

theorem CanAuthorizeApprovalDelegated.correct : CanAuthorizeApprovalDelegated.spec := by
  intro decisionMode actionScope authAssurance allowedActions runTaint policyActive hasRun
  go_verify [CanAuthorizeApprovalDelegated]
go_spec CanAuthorizeApprovalDelegated.correct

theorem approval_non_human_denied (pk mr rr sc : String) (h : pk ≠ "human") :
    canDecideApprovalRoleSpec (peerBool id) pk mr rr sc = false := by
  simp [canDecideApprovalRoleSpec, peerBool, h]

theorem approval_protected_scope_requires_owner (pk mr rr sc : String)
    (hScope : sc = "scm_merge" ∨ sc = "scm_release" ∨ sc = "trust_core_override")
    (h : canDecideApprovalRoleSpec (peerBool id) pk mr rr sc = true) :
    pk = "human" ∧ mr = "owner" := by
  rcases hScope with rfl | rfl | rfl <;>
    (simp [canDecideApprovalRoleSpec, isApprovalProtectedScope, approvalProtectedScopes, peerBool, List.head!] at h; exact ⟨h.1, h.2⟩)

theorem approval_high_risk_interactive_requires_biometric (sc aa : String)
    (dev bio vis plen ch : Bool)
    (h : canAuthorizeApprovalInteractiveSpec (peerBool id) "approved" "interactive" sc aa true dev bio vis plen ch = true) :
    (aa = "hardware_biometric" ∨ aa = "hardware_biometric_visual_diff") ∧ bio = true ∧ plen = true ∧ ch = true := by
  simp [canAuthorizeApprovalInteractiveSpec, approvalBiometricAssurances, peerBool, List.head!] at h
  rcases h with ⟨_, hBio, _⟩
  exact ⟨hBio.1, hBio.2.1, hBio.2.2.1, hBio.2.2.2⟩

theorem approval_trust_core_requires_visual_diff (dm aa : String)
    (hr dev bio vis plen ch : Bool)
    (h : canAuthorizeApprovalInteractiveSpec (peerBool id) "approved" dm "trust_core_override" aa hr dev bio vis plen ch = true) :
    aa = "hardware_biometric_visual_diff" ∧ vis = true := by
  simp [canAuthorizeApprovalInteractiveSpec, peerBool, List.head!] at h
  exact h.2.2

theorem approval_delegated_release_forbids_external_taint (aa act : String) (pa hasRun : Bool) :
    canAuthorizeApprovalDelegatedSpec (peerBool id) "delegated_policy" "scm_release" aa act "external" pa hasRun = false := by
  simp [canAuthorizeApprovalDelegatedSpec, approvalDelegatedScopes, peerBool, List.head!]

theorem CanContinueBoundedScan.correct : CanContinueBoundedScan.spec := by
  intro visited limit
  go_verify [CanContinueBoundedScan]
go_spec CanContinueBoundedScan.correct

theorem CanContinueProgressScan.correct : CanContinueProgressScan.spec := by
  intro visited limit overflowed
  go_verify [CanContinueProgressScan]
go_spec CanContinueProgressScan.correct

theorem CanRetryStep.correct : CanRetryStep.spec := by
  intro attempt maxAttempts retryable
  go_verify [CanRetryStep]
go_spec CanRetryStep.correct

theorem CanCompareReplayRuns.correct : CanCompareReplayRuns.spec := by
  intro fpA fpB
  go_verify [CanCompareReplayRuns]
go_spec CanCompareReplayRuns.correct

theorem ClassifyReplayDecision.correct : ClassifyReplayDecision.spec := by
  intro status stopReason denyDomain
  go_verify [ClassifyReplayDecision]
go_spec ClassifyReplayDecision.correct

theorem CanPairDevice.correct : CanPairDevice.spec := by
  intro principalKind deviceKind visualDiffCapable
  go_verify [CanPairDevice]
go_spec CanPairDevice.correct

theorem CanConfigureOwnerPlaybook.correct : CanConfigureOwnerPlaybook.spec := by
  intro principalKind memberRole requireBiometric maxRiskScoreBps
  go_verify [CanConfigureOwnerPlaybook]
go_spec CanConfigureOwnerPlaybook.correct

theorem CanConfigureMergePolicy.correct : CanConfigureMergePolicy.spec := by
  intro principalKind memberRole touchesTrustCore maxDiffLines createdAt expiresAt
  go_verify [CanConfigureMergePolicy]
go_spec CanConfigureMergePolicy.correct

theorem pair_device_wearable_forbids_visual_diff (pk : String) :
    canPairDeviceSpec (peerBool id) pk "biometric_wearable" true = false := by
  simp [canPairDeviceSpec, peerBool]

theorem owner_playbook_requires_human_owner_and_bio_cliff (pk role : String)
    (bio nonNeg withinMax belowBio : Bool)
    (h : canConfigureOwnerPlaybookSpec (peerBool id) pk role bio nonNeg withinMax belowBio = true) :
    pk = "human" ∧ role = "owner" ∧ nonNeg = true ∧ withinMax = true ∧ (bio = true ∨ belowBio = true) := by
  simp [canConfigureOwnerPlaybookSpec, peerBool] at h
  exact ⟨h.1, h.2.1, h.2.2.1, h.2.2.2.1, h.2.2.2.2⟩

theorem merge_policy_forbids_trust_core_and_over_ttl (pk role : String) (diffPos ttlValid : Bool) :
    canConfigureMergePolicySpec (peerBool id) pk role true diffPos ttlValid = false ∧
    canConfigureMergePolicySpec (peerBool id) pk role false diffPos false = false := by
  simp [canConfigureMergePolicySpec, peerBool]

theorem CanAllowExternalSpaceEgress.correct : CanAllowExternalSpaceEgress.spec := by
  intro inferenceEgress channelEgress
  go_verify [CanAllowExternalSpaceEgress]
go_spec CanAllowExternalSpaceEgress.correct

theorem CanJoinSpaceMember.correct : CanJoinSpaceMember.spec := by
  intro memberActive trustZone transport inferenceEgress channelEgress editorMode
  go_verify [CanJoinSpaceMember]
go_spec CanJoinSpaceMember.correct

theorem space_external_requires_both_egress_axes (inf ch : String)
    (h : canAllowExternalSpaceEgressSpec (peerBool id) inf ch = true) :
    inf = "cloud_allowed" ∧ ch ≠ "none" := by
  simp [canAllowExternalSpaceEgressSpec, peerBool] at h
  exact h

theorem space_cloud_and_acp_forbid_worktree (active : Bool) (tr inf ch tz : String) :
    canJoinSpaceMemberSpec (peerBool id) active "external_cloud" tr inf ch "workspace_worktree" = false ∧
    canJoinSpaceMemberSpec (peerBool id) active tz "official_harness_acp" inf ch "workspace_worktree" = false := by
  simp [canJoinSpaceMemberSpec, canAllowExternalSpaceEgressSpec, peerCloud, peerBool]

theorem CanSetChainEditor.correct : CanSetChainEditor.spec := by
  intro update had assigned bound oldID newID role model family prev next
  go_verify [CanSetChainEditor]
go_spec CanSetChainEditor.correct

theorem CanWriteCollabRound.correct : CanWriteCollabRound.spec := by
  intro update assigned bound recorded lead chainLead family chainFamily model prior
  go_verify [CanWriteCollabRound]
go_spec CanWriteCollabRound.correct

theorem ShouldYankRelease.correct : ShouldYankRelease.spec := by
  intro stage status
  go_verify [ShouldYankRelease]
go_spec ShouldYankRelease.correct

theorem MatchesReleaseRecheck.correct : MatchesReleaseRecheck.spec := by
  intro yank prevStage prevSmoke stage smoke
  go_verify [MatchesReleaseRecheck]
go_spec MatchesReleaseRecheck.correct

theorem ReleaseReceiptsFrozen.correct : ReleaseReceiptsFrozen.spec := by
  intro stage stamped
  go_verify [ReleaseReceiptsFrozen]
go_spec ReleaseReceiptsFrozen.correct

theorem CanSubmitReviewVerdict.correct : CanSubmitReviewVerdict.spec := by
  intro reviewer selfReview familyMatch approve p0 p1
  go_verify [CanSubmitReviewVerdict]
go_spec CanSubmitReviewVerdict.correct

theorem CanBindAIPeerConnector.correct : CanBindAIPeerConnector.spec := by
  intro ai bound enabled sameZone
  go_verify [CanBindAIPeerConnector]
go_spec CanBindAIPeerConnector.correct

theorem CanBindACPOwner.correct : CanBindACPOwner.spec := by
  intro acp human
  go_verify [CanBindACPOwner]
go_spec CanBindACPOwner.correct

theorem CanAssignProjectRole.correct : CanAssignProjectRole.spec := by
  intro owner admin human
  go_verify [CanAssignProjectRole]
go_spec CanAssignProjectRole.correct

theorem CanMutateProjectOwner.correct : CanMutateProjectOwner.spec := by
  intro owner remains sameProject other
  go_verify [CanMutateProjectOwner]
go_spec CanMutateProjectOwner.correct

theorem ValidSnapshotEvent.correct : ValidSnapshotEvent.spec := by
  intro found sameProject source within
  go_verify [ValidSnapshotEvent]
go_spec ValidSnapshotEvent.correct

theorem CanCollectMCP.correct : CanCollectMCP.spec := by
  intro valid caller project active
  go_verify [CanCollectMCP]
go_spec CanCollectMCP.correct

theorem ResolveStreamResumeCursor.correct : ResolveStreamResumeCursor.spec := by
  intro queryOK headerOK consistent
  go_verify [ResolveStreamResumeCursor]
go_spec ResolveStreamResumeCursor.correct

theorem CanConsultMCP.correct : CanConsultMCP.spec := by
  intro peer model run tokens
  go_verify [CanConsultMCP]
go_spec CanConsultMCP.correct

theorem CanScheduleMCP.correct : CanScheduleMCP.spec := by
  intro automation slot encoded bounded
  go_verify [CanScheduleMCP]
go_spec CanScheduleMCP.correct

end LeanRein.Policy
