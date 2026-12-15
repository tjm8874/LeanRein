import LeanRein.WebPilot
import Lean
import Lean.Util.CollectAxioms
import LeanRein.ConfigSchema
import LeanRein.LoopGuards
import LeanRein.ReplayAudit
import LeanRein.Constants
import LeanRein.SSOTIr
import LeanRein.SQLSchemaSSOT
import LeanRein.AgentLoop
import LeanRein.CapabilityRouter
import LeanRein.BudgetLedger
import LeanRein.SessionRun
import LeanRein.ApprovalAcl
import LeanRein.ClientSurface
import LeanRein.HashEdit
import LeanRein.OracleKernel
import LeanRein.GoRefinement
import LeanRein.SQLTriggerSpec
import LeanRein.StatefulConformance
import LeanRein.RelationalSqlSpec
import LeanRein.StatementAbort
import LeanRein.Gen.Policy
import LeanRein.Proofs.Policy
import LeanRein.Bridge.Policy
import LeanRein.VerifyRoot

namespace LeanRein

structure TheoremRef where
  file     : String
  declName : String
  summary  : String
  deriving DecidableEq, Repr

def verifiedTheoremCatalog : List TheoremRef :=
  [ { file := "spec/LeanRein/ConfigSchema.lean"
      declName := "LeanRein.ConfigSchema.ceiling_monotone"
      summary := "Effective runtime security never exceeds Owner Ceiling across inference egress, channel egress, or daily budget" }
  , { file := "spec/LeanRein/ConfigSchema.lean"
      declName := "LeanRein.ConfigSchema.ceiling_idempotent"
      summary := "Re-applying Owner Ceiling projection is idempotent" }
  , { file := "spec/LeanRein/ConfigSchema.lean"
      declName := "LeanRein.ConfigSchema.canonical_leaf_count"
      summary := "Canonical Self-Documented JSON schema contains all 22 4-field configuration leaves" }
  , { file := "spec/LeanRein/AgentLoop.lean"
      declName := "LeanRein.AgentLoop.terminates"
      summary := "Agent step transition halts strictly once maxTurns is reached" }
  , { file := "spec/LeanRein/AgentLoop.lean"
      declName := "LeanRein.AgentLoop.stall_halts_after_warning"
      summary := "8-step semantic stall or tool-call loop transitions cleanly to loopDetected after warning injection" }
  , { file := "spec/LeanRein/AgentLoop.lean"
      declName := "LeanRein.AgentLoop.hop_limit_safe_checkpoint"
      summary := "Multi-AI collab_chains preserve hopCount <= maxHops and spent + reserved <= budget via waitingHumanCheckpoint" }
  , { file := "spec/LeanRein/CapabilityRouter.lean"
      declName := "LeanRein.CapabilityRouter.transport_zone_sound"
      summary := "External transports (vendorApi, a2a, officialHarnessAcp) force externalCloud zone and forbid workspaceWorktree editing" }
  , { file := "spec/LeanRein/CapabilityRouter.lean"
      declName := "LeanRein.CapabilityRouter.egress_no_leak"
      summary := "External cloud peer dispatch requires cloudAllowed inference egress, non-none channel egress, enabled connector, and member consent" }
  , { file := "spec/LeanRein/BudgetLedger.lean"
      declName := "LeanRein.BudgetLedger.no_overspend"
      summary := "All 6 budget tiers (Owner/Project/Automation/Chain/Run/Step) preserve spent + reserved <= cap under pre-dispatch reservation" }
  , { file := "spec/LeanRein/BudgetLedger.lean"
      declName := "LeanRein.BudgetLedger.parallel_unsettled_blocks_overrun"
      summary := "Concurrent unsettled reservations block parallel budget overruns before settlement" }
  , { file := "spec/LeanRein/BudgetLedger.lean"
      declName := "LeanRein.BudgetLedger.quota_evacuates_before_exhaustion"
      summary := "Subscription plan quota window >= 95% deterministically triggers checkpointAndEvacuate" }
  , { file := "spec/LeanRein/BudgetLedger.lean"
      declName := "LeanRein.BudgetLedger.unknown_outcome_no_refund_and_conserves"
      summary := "Inference settlement conserves reserved micro-USD across all outcomes and never refunds dispatched_unknown" }
  , { file := "spec/LeanRein/BudgetLedger.lean"
      declName := "LeanRein.BudgetLedger.tier3_automation_cap_clamps_down"
      summary := "Positive DB automation_per_fire cap strictly clamps effective Tier 3 cap downward regardless of caller input" }
  , { file := "spec/LeanRein/SessionRun.lean"
      declName := "LeanRein.SessionRun.fork_point_in_time_isolated"
      summary := "Forked sessions cannot observe parent events appended after fork_max_event_seq" }
  , { file := "spec/LeanRein/SessionRun.lean"
      declName := "LeanRein.SessionRun.multi_level_fork_preserves_ancestry"
      summary := "Multi-level forked sessions preserve all visible ancestor events <= cumulative min(fork_max_seq)" }
  , { file := "spec/LeanRein/SessionRun.lean"
      declName := "LeanRein.SessionRun.share_same_project_and_frozen"
      summary := "Cross-space shared snapshots forbid cross-project leakage and freeze visibility at snapshotMaxSeq" }
  , { file := "spec/LeanRein/SessionRun.lean"
      declName := "LeanRein.SessionRun.tombstone_irreversible"
      summary := "GDPR tombstoned session events cannot be restored or overwritten" }
  , { file := "spec/LeanRein/SessionRun.lean"
      declName := "LeanRein.SessionRun.outbox_single_winner_and_revoke_cancel"
      summary := "Outbox lease admits at most one concurrent worker and cancels queued/leased sends upon revocation or egress downgrade" }
  , { file := "spec/LeanRein/SessionRun.lean"
      declName := "LeanRein.SessionRun.packet_files_confined"
      summary := "Peer dispatch context_files are strictly confined under workspace root, regular files, non-symlinks, and non-secret paths" }
  , { file := "spec/LeanRein/ApprovalAcl.lean"
      declName := "LeanRein.ApprovalAcl.taint_monotonic"
      summary := "Run taint_class escalates monotonically (none <= repoPinned <= external) and never downgrades" }
  , { file := "spec/LeanRein/ApprovalAcl.lean"
      declName := "LeanRein.ApprovalAcl.write_local_no_approval_fatigue"
      summary := "Isolated worktree write_local stays at 1500 bps (< 2500 auto-allow threshold) regardless of taint_class" }
  , { file := "spec/LeanRein/ApprovalAcl.lean"
      declName := "LeanRein.ApprovalAcl.high_risk_requires_fresh_biometric_challenge"
      summary := "Single-device approval with risk >= 7500 bps requires hardwareBiometric assurance and a fresh 1-time challenge" }
  , { file := "spec/LeanRein/ApprovalAcl.lean"
      declName := "LeanRein.ApprovalAcl.delegated_policy_blocks_external_taint_release"
      summary := "Delegated owner_playbooks never auto-approve external-tainted runs or merge/release/trust-core actions" }
  , { file := "spec/LeanRein/ApprovalAcl.lean"
      declName := "LeanRein.ApprovalAcl.cross_family_quorum_sound"
      summary := "Blind review quorum guarantees all required reviewers, 0 request_changes, 0 P0/P1, >=2 approvals, and distinct model families" }
  , { file := "spec/LeanRein/ApprovalAcl.lean"
      declName := "LeanRein.ApprovalAcl.release_requires_five_smoke_and_auto_yanks"
      summary := "Release publication requires tag==merge SHA and 5 smoke-verified <=30 MiB Tier-1 binaries, and failed rechecks auto-yank" }
  , { file := "spec/LeanRein/ApprovalAcl.lean"
      declName := "LeanRein.ApprovalAcl.memory_write_taint_join_monotone"
      summary := "Memory write taint join is monotone in both DB run taint and input taint, and DB taint > none never produces a clean write" }
  , { file := "spec/LeanRein/HashEdit.lean"
      declName := "LeanRein.HashEdit.atomic_preserve_on_mismatch"
      summary := "Hash-Anchored Edit preserves original file lines untouched on any LINE#HASH mismatch" }
  , { file := "spec/LeanRein/HashEdit.lean"
      declName := "LeanRein.HashEdit.rewind_restores_exact_tree"
      summary := "Worktree step rewind deterministically restores the exact pre-edit git tree SHA" }
  , { file := "spec/LeanRein/OracleKernel.lean"
      declName := "LeanRein.OracleKernel.risk_all_480_kernel_sound"
      summary := "Kernel reduction (by decide) verifies all 480 risk combinations satisfy bounds, floors, and external-taint auto-approve bans" }
  , { file := "spec/LeanRein/OracleKernel.lean"
      declName := "LeanRein.OracleKernel.egress_all_36_kernel_sound"
      summary := "Kernel reduction (by decide) verifies all 36 egress combinations enforce local_only, consent, and loopback soundness" }
  , { file := "spec/LeanRein/GoRefinement.lean"
      declName := "LeanRein.GoRefinement.go_compute_risk_refines_spec"
      summary := "Go wire-string risk model refines Lean computeRiskBps identically across all 480 closed enum combinations" }
  , { file := "spec/LeanRein/GoRefinement.lean"
      declName := "LeanRein.GoRefinement.go_escalate_taint_unknown_fail_closed"
      summary := "Go EscalateTaint fails closed to external for any unbounded unknown wire string" }
  , { file := "spec/LeanRein/GoRefinement.lean"
      declName := "LeanRein.GoRefinement.go_auto_approve_unknown_fail_closed"
      summary := "Go CanAutoApproveViaPlaybook fails closed to false for any unbounded unknown taint string" }
  , { file := "spec/LeanRein/SQLTriggerSpec.lean"
      declName := "LeanRein.SQLTriggerSpec.sql_taint_trigger_forbids_downgrade"
      summary := "SQLite runs_taint_monotonic trigger WHEN/RAISE predicate aborts every taint downgrade" }
  , { file := "spec/LeanRein/SQLTriggerSpec.lean"
      declName := "LeanRein.SQLTriggerSpec.sql_effect_trigger_requires_valid_approval"
      summary := "SQLite external_effects_consume_approval trigger aborts unapproved tainted sends and invalid/expired/mismatched approvals" }
  , { file := "spec/LeanRein/Proofs/Policy.lean"
      declName := "LeanRein.Policy.ClampTaintRank.correct"
      summary := "Machine-extracted go2lean ClampTaintRank clamps out-of-range taint ranks fail-closed to external (2)" }
  , { file := "spec/LeanRein/Proofs/Policy.lean"
      declName := "LeanRein.Policy.IsTerminalRunStatus.correct"
      summary := "Machine-extracted go2lean IsTerminalRunStatus identifies completed/cancelled/failed as absorbing terminals" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.bindPeer_guard"
      summary := "#216 CanBindAIPeerConnector governance invariant and generated policy agreement" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.bindPeer_refines"
      summary := "#216 CanBindAIPeerConnector governance invariant and generated policy agreement" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.peer_binding_sound"
      summary := "#216 CanBindAIPeerConnector governance invariant and generated policy agreement" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.bindACP_guard"
      summary := "#216 CanBindACPOwner governance invariant and generated policy agreement" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.bindACP_refines"
      summary := "#216 CanBindACPOwner governance invariant and generated policy agreement" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.acp_human_owner"
      summary := "#216 CanBindACPOwner governance invariant and generated policy agreement" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.assignRole_guard"
      summary := "#216 CanAssignProjectRole governance invariant and generated policy agreement" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.assignRole_refines"
      summary := "#216 CanAssignProjectRole governance invariant and generated policy agreement" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.nonhuman_role"
      summary := "#216 CanAssignProjectRole governance invariant and generated policy agreement" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.mutateOwner_guard"
      summary := "#216 CanMutateProjectOwner governance invariant and generated policy agreement" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.mutateOwner_refines"
      summary := "#216 CanMutateProjectOwner governance invariant and generated policy agreement" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.last_owner_stays"
      summary := "#216 CanMutateProjectOwner governance invariant and generated policy agreement" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.verifyOriginExact_refines"
      summary := "Machine-extracted go2lean VerifyOriginExact refines strict exact non-empty WebAuthn origin equality with zero panics" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.v132_prefix_origin_not_refines"
      summary := "Regression proof that v1.3.2 prefix-matching origin check violates RefinesOrigin" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.verifyHardwareBiometric_refines"
      summary := "Machine-extracted go2lean VerifyHardwareBiometricAssurance requires both hardware attestation and UV flag" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.escalateTaintRank_refines"
      summary := "Machine-extracted go2lean EscalateTaintRank refines monotonic fail-closed taint escalation" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.allowExternalEffect_refines"
      summary := "Machine-extracted go2lean AllowExternalEffect refines approval guard for external tainted sinks" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.clampPositiveCap_refines"
      summary := "Machine-extracted go2lean ClampPositiveCap refines downward server/DB budget cap clamping" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.canRefundOnCancel_refines"
      summary := "Machine-extracted go2lean CanRefundOnCancel permits refund strictly when inFlightEffects == 0 and activeInferenceCalls == 0" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.isSafeTargetRef_refines"
      summary := "Machine-extracted go2lean IsSafeTargetRef refines Git target ref safety guard with zero panics" }
  , { file := "spec/LeanRein/Constants.lean"
      declName := "LeanRein.Constants.risk_cliffs_strictly_ordered"
      summary := "All Lean-generated risk cliff constants satisfy 1500 < 2500 < 7500 < 9500 <= 10000" }
  , { file := "spec/LeanRein/Constants.lean"
      declName := "LeanRein.Constants.loop_and_ttl_cliffs_sound"
      summary := "All Lean-generated loop, stall, quota (95%), compaction (20), and TTL cliffs are positive and ordered" }
  , { file := "spec/LeanRein/SQLSchemaSSOT.lean"
      declName := "LeanRein.SQLSchemaSSOT.sql_ssot_external_kinds_complete"
      summary := "SQLSchemaSSOT governs all 9 external target_kind values synced with db/schema.sql" }
  , { file := "spec/LeanRein/SQLSchemaSSOT.lean"
      declName := "LeanRein.SQLSchemaSSOT.sql_ssot_critical_tables_and_triggers_nonempty"
      summary := "SQLSchemaSSOT locks 12 critical tables, 59 closed CHECK enums, and 47 trigger contracts" }
  , { file := "spec/LeanRein/WebPilot.lean"
      declName := "LeanRein.WebPilot.login_active"
      summary := "Web pilot login_active (#214)" }
  , { file := "spec/LeanRein/WebPilot.lean"
      declName := "LeanRein.WebPilot.replay"
      summary := "Web pilot replay (#214)" }
  , { file := "spec/LeanRein/WebPilot.lean"
      declName := "LeanRein.WebPilot.owned_write"
      summary := "Web pilot owned_write (#214)" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.all_fsms_well_formed"
      summary := "All 3 SSOTIr FSMs (runs, approvals, external_effects) are well-formed with closed states and non-outgoing terminals" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.run_reconcile_cancel_only"
      summary := "runs.status reconcile_required may transition strictly and only to cancelled (#116)" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.run_reconcile_cannot_step"
      summary := "runs.status reconcile_required and terminal states cannot be stepped (#116)" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.all_fsm_terminals_absorbing"
      summary := "All terminal states across runs, approvals, and external_effects are strictly absorbing" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.approvals_pending_only_transitions"
      summary := "approvals.status allows transitions strictly from pending to approved/rejected/expired" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.effect_terminal_and_reconcile_sound"
      summary := "external_effects.status terminals are irreversible and reconcile_required resolves only to confirmed/failed" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.taint_domain_strictly_ranked"
      summary := "Unified taint_class domain ranks none=0 < repo_pinned=1 < external=2 with fail-closed unknown=2" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.schema_enum_registry_complete"
      summary := "Unified SSOTIr enum registry covers all 59 string CHECK columns and 9/11 external target_kind values" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.peer_joint_no_orphan_reserved"
      summary := "Atomic peer dispatch x reservation joint FSM makes (prepared, reserved) unrepresentable (#131)" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.peer_joint_recovery_idempotent"
      summary := "Expired peer dispatch crash recovery is idempotent and leaves confirmed/unknown-settled rows unchanged (#129/#131)" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.peer_joint_budget_reject_zero_res"
      summary := "Atomic budget rejection terminates effect as failed with zero active reservations (#100/#131)" }
  , { file := "spec/LeanRein/StatefulConformance.lean"
      declName := "LeanRein.StatefulConformance.stateful_step_preserves_invariants"
      summary := "Single stateful peer dispatch/crash/recovery step preserves cap, conservation, and zero-orphan invariants (#133)" }
  , { file := "spec/LeanRein/StatefulConformance.lean"
      declName := "LeanRein.StatefulConformance.stateful_trace_preserves_invariants"
      summary := "Arbitrary finite event traces preserve budget cap, micro-USD conservation, and zero orphan reserved (#133)" }
  , { file := "spec/LeanRein/StatefulConformance.lean"
      declName := "LeanRein.StatefulConformance.stateful_downgrade_allows_in_flight_confirm"
      summary := "In-flight dispatchedReserved peer call still confirms and settles after egress downgrade (#127/#133)" }
  , { file := "spec/LeanRein/StatefulConformance.lean"
      declName := "LeanRein.StatefulConformance.stateful_crash_recovery_zero_orphan_and_idempotent"
      summary := "Crash recovery eliminates orphan reserved rows and is idempotent on repeat execution (#129/#131/#133)" }
  , { file := "spec/LeanRein/RelationalSqlSpec.lean"
      declName := "LeanRein.RelationalSqlSpec.relational_fork_cte_monotone"
      summary := "Relational algebra model of WITH RECURSIVE fork taint CTE is monotone under event appends (#133)" }
  , { file := "spec/LeanRein/RelationalSqlSpec.lean"
      declName := "LeanRein.RelationalSqlSpec.relational_fork_point_in_time_isolated"
      summary := "Relational fork CTE isolates child sessions from parent events appended after forked_at_event_id (#133)" }
  , { file := "spec/LeanRein/RelationalSqlSpec.lean"
      declName := "LeanRein.RelationalSqlSpec.relational_usage_summary_conserves"
      summary := "Relational usage_ledger aggregation conserves reserved + settled + refunded = committedTotal (#133)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.fsm_run_terminal_absorbing"
      summary := "Machine-extracted go2lean CanTransitionRunStatus enforces Lean SSOTIr FSM absorption and reconcile_required->cancelled only" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.fsm_run_can_step_guard"
      summary := "Machine-extracted go2lean CanStepRunStatus blocks stepping reconcile_required and terminal runs" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.fsm_approval_pending_only"
      summary := "Machine-extracted go2lean CanTransitionApprovalStatus restricts transitions strictly to pending approvals" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.fsm_effect_canceled_immutable"
      summary := "Machine-extracted go2lean CanFinalizeEffect forbids finalizing canceled_before_dispatch effects" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.fsm_stall_cliff_sound"
      summary := "Machine-extracted go2lean StallAction enforces Lean-generated StallWarnSteps (8) and StallHaltSteps (9)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.identity_human_role_guard"
      summary := "Machine-extracted go2lean CanDecideApprovalRole enforces human-only and owner-only protected scope approval" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.identity_same_project_share"
      summary := "Machine-extracted go2lean CanShareAcrossProjects forbids cross-project topic sharing" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.identity_fork_visibility"
      summary := "Machine-extracted go2lean IsEventVisibleInFork enforces point-in-time fork event visibility" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.identity_tombstone_irreversible"
      summary := "Machine-extracted go2lean CanRestoreTombstone enforces GDPR tombstone irreversibility" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.budget_project_airgap_and_cap"
      summary := "Machine-extracted go2lean AllowProjectBudget blocks airgapped 0-budget calls and overflow-free overruns" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.budget_bounded_settlement_conserves"
      summary := "Machine-extracted go2lean BoundedSettlement conserves 0 <= settled <= reserved and never refunds unknown" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.budget_chain_reserved_nonneg"
      summary := "Machine-extracted go2lean NextChainReserved guarantees non-negative clamped chain reservation updates" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.budget_quota_evacuate_cliff"
      summary := "Machine-extracted go2lean ShouldEvacuateQuota enforces Lean-generated QuotaEvacuatePct (95%) cliff" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.usage_ledger_reserved_only_transitions"
      summary := "Lean SSOTIr usage_ledger.state FSM allows transitions only from reserved and keeps settled/unknown/refunded absorbing (#134)" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.peer_joint_refund_forbids_confirmed_or_reconcile"
      summary := "Lean SSOTIr PeerDispatchJointState forbids refunding reservations linked to confirmed or reconcile_required external_effects (#134)" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.ast_wiring_covers_all_fsms"
      summary := "Lean SSOTIr Gate 2F AST method wiring manifest covers all 4 FSM guards and joint refund invariant (#135)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.fsm_usage_ledger_reserved_only"
      summary := "Machine-extracted go2lean CanTransitionUsageState refines usage_ledger.state reserved-only FSM (#134)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.peer_joint_refund_guard_sound"
      summary := "Machine-extracted go2lean CanRefundLedgerForEffect refines PeerDispatchJointState no-refund guard (#134)" }
  , { file := "spec/LeanRein/RelationalSqlSpec.lean"
      declName := "LeanRein.RelationalSqlSpec.multitable_chain_monus_conserves"
      summary := "Multi-table monus conservation over collab_chains and usage_ledger preserves committed balance and budget cap (#145)" }
  , { file := "spec/LeanRein/RelationalSqlSpec.lean"
      declName := "LeanRein.RelationalSqlSpec.multitable_confirmed_effect_no_refund_ledger"
      summary := "Multi-table joint consistency forbids refunding any usage_ledger row linked to a confirmed or reconcile_required external_effect (#145)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.reconcile_chain_balance_safe"
      summary := "Machine-extracted go2lean CanAutoReconcileChainBalance never overwrites unbacked balances or manual adjustments (#143)" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.release_yanked_absorbing_and_published_yank_only"
      summary := "Lean SSOTIr release_ledgers.release_stage FSM makes yanked absorbing and allows published -> yanked only (#147)" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.merge_queue_terminals_absorbing"
      summary := "Lean SSOTIr merge_queue.status FSM makes merged and aborted strictly absorbing (#147)" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.collab_chain_terminals_absorbing"
      summary := "Lean SSOTIr collab_chains.stage FSM makes completed and aborted strictly absorbing (#147)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.fsm_release_terminal_yanked"
      summary := "Machine-extracted go2lean IsTerminalReleaseStage identifies yanked as absorbing (#147)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.fsm_release_stage_monotonic"
      summary := "Machine-extracted go2lean CanTransitionReleaseStage enforces monotonic release pipeline & yanked absorption (#147)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.fsm_merge_queue_terminal"
      summary := "Machine-extracted go2lean IsTerminalMergeQueueStatus identifies merged/aborted as absorbing (#147)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.fsm_merge_queue_transitions"
      summary := "Machine-extracted go2lean CanTransitionMergeQueueStatus blocks transitions out of merged/aborted (#147)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.fsm_collab_chain_terminal"
      summary := "Machine-extracted go2lean IsTerminalCollabChainStage identifies completed/aborted as absorbing (#147)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.fsm_collab_chain_transitions"
      summary := "Machine-extracted go2lean CanTransitionCollabChainStage blocks transitions out of completed/aborted (#147)" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.paired_devices_revoked_absorbing"
      summary := "Lean SSOTIr paired_devices.status FSM makes revoked strictly absorbing (revoked -> active impossible, #151)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.fsm_paired_device_active"
      summary := "Machine-extracted go2lean IsPairedDeviceActive identifies active paired devices (#151)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.fsm_paired_device_terminal"
      summary := "Machine-extracted go2lean IsTerminalPairedDeviceStatus identifies revoked as absorbing (#151)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.fsm_paired_device_transitions"
      summary := "Machine-extracted go2lean CanTransitionPairedDeviceStatus allows only active -> revoked (#151)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.approval_session_token_guard"
      summary := "Machine-extracted go2lean CanApproveWithSessionToken forbids session_token for high-risk or critical scopes (#151)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.approval_device_key_guard"
      summary := "Machine-extracted go2lean CanApproveWithDeviceKey forbids device_key for high-risk or critical scopes (#151)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.approval_hardware_device_kind_guard"
      summary := "Machine-extracted go2lean IsHardwareBiometricDeviceKind restricts hardware attestation to enrolled biometric_wearable/smartphone_pwa (#151)" }
  , { file := "spec/LeanRein/ClientSurface.lean"
      declName := "LeanRein.ClientSurface.read_only_ceiling"
      summary := "Client design: Ask and Plan only allow reads, and every task effect needs a core grant" }
  , { file := "spec/LeanRein/ClientSurface.lean"
      declName := "LeanRein.ClientSurface.approval_bound"
      summary := "Client design: Approval requires the current binding, a nonempty digest and a core grant" }
  , { file := "spec/LeanRein/ClientSurface.lean"
      declName := "LeanRein.ClientSurface.override_requires_review"
      summary := "Client design: Trust-core override requires fresh visual review with hardware assurance" }
  , { file := "spec/LeanRein/ClientSurface.lean"
      declName := "LeanRein.ClientSurface.success_is_confirmed"
      summary := "Client design: Only a completed snapshot of the selected project and run can signal success" }
  , { file := "spec/LeanRein/ClientSurface.lean"
      declName := "LeanRein.ClientSurface.cancel_preserves_terminal"
      summary := "Client design: A cancel request preserves all terminal states" }
  , { file := "spec/LeanRein/ClientSurface.lean"
      declName := "LeanRein.ClientSurface.cursor_never_regresses"
      summary := "Client design: Applying an event batch cannot decrease the session cursor" }
  , { file := "spec/LeanRein/ClientSurface.lean"
      declName := "LeanRein.ClientSurface.replay_is_idempotent"
      summary := "Client design: Reapplying the same event batch preserves the resulting cursor" }
  , { file := "spec/LeanRein/Proofs/Policy.lean"
      declName := "LeanRein.Policy.CanResumeParkedRun.correct"
      summary := "Resume only the exact approved request under agent control" }
  , { file := "spec/LeanRein/Proofs/Policy.lean"
      declName := "LeanRein.Policy.CanRecordCanary.correct"
      summary := "Only an admin may report a score within the basis point range" }
  , { file := "spec/LeanRein/Proofs/Policy.lean"
      declName := "LeanRein.Policy.CanReturnToolArtifact.correct"
      summary := "A successful read must match the committed length and digest" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.isValidPeerConnectorSpec_refines"
      summary := "Connector matrix agrees with the extracted Go policy" }
  , { file := "spec/LeanRein/Proofs/Policy.lean"
      declName := "LeanRein.Policy.IsValidPeerConnectorSpec.correct"
      summary := "Connector matrix satisfies the generated contract" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.canPreparePeerDispatchEgress_refines"
      summary := "Project egress and ownership agrees with the extracted Go policy" }
  , { file := "spec/LeanRein/Proofs/Policy.lean"
      declName := "LeanRein.Policy.CanPreparePeerDispatchEgress.correct"
      summary := "Project egress and ownership satisfies the generated contract" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.canUpdatePeerDispatchEgress_refines"
      summary := "Recovery with fixed bindings agrees with the extracted Go policy" }
  , { file := "spec/LeanRein/Proofs/Policy.lean"
      declName := "LeanRein.Policy.CanUpdatePeerDispatchEgress.correct"
      summary := "Recovery with fixed bindings satisfies the generated contract" }
  , { file := "spec/LeanRein/Proofs/Policy.lean"
      declName := "LeanRein.Policy.peer_cloud_both_axes"
      summary := "Cloud dispatch requires both egress grants" }
  , { file := "spec/LeanRein/Proofs/Policy.lean"
      declName := "LeanRein.Policy.peer_disabled_denied"
      summary := "Disabled connectors cannot prepare" }
  , { file := "spec/LeanRein/Proofs/Policy.lean"
      declName := "LeanRein.Policy.peer_acp_requires_owner"
      summary := "ACP requires an identified run and its owner" }
  , { file := "spec/LeanRein/Proofs/Policy.lean"
      declName := "LeanRein.Policy.peer_update_preserves_binding"
      summary := "Settlement cannot rebind an effect" }
  , { file := "spec/LeanRein/Proofs/Policy.lean"
      declName := "LeanRein.Policy.peer_settlement_after_revocation"
      summary := "Revocation blocks new sends but allows existing settlement" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.canDecideApprovalRole_refines"
      summary := "Approval human-role matrix agrees with the extracted Go policy (#167)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.approval_interactive_guard"
      summary := "Machine-extracted go2lean CanAuthorizeApprovalInteractive enforces biometric/visual-diff/proof-length guards (#167)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.approval_delegated_guard"
      summary := "Machine-extracted go2lean CanAuthorizeApprovalDelegated enforces delegated merge_policy & non-external taint guards (#167)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.canAuthorizeApprovalDelegated_refines"
      summary := "Delegated approval policy matrix agrees with the extracted Go policy (#167)" }
  , { file := "spec/LeanRein/Proofs/Policy.lean"
      declName := "LeanRein.Policy.approval_non_human_denied"
      summary := "Non-human principals can never decide approvals (#167)" }
  , { file := "spec/LeanRein/Proofs/Policy.lean"
      declName := "LeanRein.Policy.approval_protected_scope_requires_owner"
      summary := "Protected scopes scm_merge, scm_release, trust_core_override always require a human owner (#167)" }
  , { file := "spec/LeanRein/Proofs/Policy.lean"
      declName := "LeanRein.Policy.approval_high_risk_interactive_requires_biometric"
      summary := "High-risk interactive approval requires hardware biometric assurance, biometric device, proof length, and valid challenge (#167)" }
  , { file := "spec/LeanRein/Proofs/Policy.lean"
      declName := "LeanRein.Policy.approval_trust_core_requires_visual_diff"
      summary := "trust_core_override approval always requires hardware_biometric_visual_diff and visual_diff_capable device (#167)" }
  , { file := "spec/LeanRein/Proofs/Policy.lean"
      declName := "LeanRein.Policy.approval_delegated_release_forbids_external_taint"
      summary := "Delegated scm_release approval strictly forbids external-tainted runs (#167)" }
  , { file := "spec/LeanRein/LoopGuards.lean"
      declName := "LeanRein.LoopGuards.bounded_scan_measure_decreases"
      summary := "Bounded scan termination measure strictly decreases on every allowed iteration (#169)" }
  , { file := "spec/LeanRein/LoopGuards.lean"
      declName := "LeanRein.LoopGuards.bounded_scan_terminates"
      summary := "Bounded scan guard returns false once visited reaches limit (#169)" }
  , { file := "spec/LeanRein/LoopGuards.lean"
      declName := "LeanRein.LoopGuards.progress_scan_halts_on_overflow"
      summary := "Progress-guarded scan halts immediately when int64 overflow is detected (#169)" }
  , { file := "spec/LeanRein/LoopGuards.lean"
      declName := "LeanRein.LoopGuards.progress_scan_terminates_at_limit"
      summary := "Progress-guarded scan halts once visited reaches limit (#169)" }
  , { file := "spec/LeanRein/LoopGuards.lean"
      declName := "LeanRein.LoopGuards.retry_measure_decreases"
      summary := "Bounded retry termination measure strictly decreases on every retry step (#169)" }
  , { file := "spec/LeanRein/LoopGuards.lean"
      declName := "LeanRein.LoopGuards.retry_loop_terminates_at_cap"
      summary := "Bounded retry loop halts once attempt reaches maxAttempts (#169)" }
  , { file := "spec/LeanRein/LoopGuards.lean"
      declName := "LeanRein.LoopGuards.retry_loop_halts_non_retryable"
      summary := "Bounded retry loop halts immediately on non-retryable outcomes (#169)" }
  , { file := "spec/LeanRein/LoopGuards.lean"
      declName := "LeanRein.LoopGuards.stall_step_halts_after_warn_or_cliff"
      summary := "Unified stall step classifier halts once stallHalt or post-warning stallWarn is reached (#128/#169)" }
  , { file := "spec/LeanRein/ReplayAudit.lean"
      declName := "LeanRein.ReplayAudit.replay_compare_requires_fingerprint_match"
      summary := "Pairwise replay comparison requires non-empty identical configuration fingerprints (#168)" }
  , { file := "spec/LeanRein/ReplayAudit.lean"
      declName := "LeanRein.ReplayAudit.replay_compare_symmetric"
      summary := "Replay config-fingerprint comparison gate is symmetric (#168)" }
  , { file := "spec/LeanRein/ReplayAudit.lean"
      declName := "LeanRein.ReplayAudit.replay_decision_class_exclusive"
      summary := "All 8 replay terminal decision classes are pairwise distinct (#168)" }
  , { file := "spec/LeanRein/ReplayAudit.lean"
      declName := "LeanRein.ReplayAudit.replay_decision_class_closed"
      summary := "ClassifyReplayDecision is total and closed over the 8 canonical terminal classes (#168)" }
  , { file := "spec/LeanRein/ReplayAudit.lean"
      declName := "LeanRein.ReplayAudit.replay_metrics_independent"
      summary := "Constructive proof that decision reproducibility, trajectory match, and evidence faithfulness are mutually independent (#168)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.loop_bounded_scan_guard"
      summary := "Machine-extracted go2lean CanContinueBoundedScan refines bounded loop guard (#169)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.loop_progress_scan_guard"
      summary := "Machine-extracted go2lean CanContinueProgressScan refines overflow-checked progress loop guard (#169)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.loop_retry_step_guard"
      summary := "Machine-extracted go2lean CanRetryStep refines bounded retry loop guard (#169)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.replay_compare_fingerprint_guard"
      summary := "Machine-extracted go2lean CanCompareReplayRuns refines config-fingerprint comparison gate (#168)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.replay_classify_decision_closed"
      summary := "Machine-extracted go2lean ClassifyReplayDecision maps every input into the 8 closed terminal classes (#168)" }
  , { file := "spec/LeanRein/Constants.lean"
      declName := "LeanRein.Constants.playbook_and_merge_policy_cliffs_sound"
      summary := "Playbook risk cliffs (2500 < 7499 < 7500 < 8999 < 9500) and merge_policy diff/TTL limits (300, 2592000) are ordered and positive (#171)" }
  , { file := "spec/LeanRein/Proofs/Policy.lean"
      declName := "LeanRein.Policy.pair_device_wearable_forbids_visual_diff"
      summary := "biometric_wearable devices can never claim visual_diff_capable=true (#171)" }
  , { file := "spec/LeanRein/Proofs/Policy.lean"
      declName := "LeanRein.Policy.owner_playbook_requires_human_owner_and_bio_cliff"
      summary := "owner_playbooks require a human project owner, bounded risk <= 8999, and biometric=true for >= 2500 bps (#171)" }
  , { file := "spec/LeanRein/Proofs/Policy.lean"
      declName := "LeanRein.Policy.merge_policy_forbids_trust_core_and_over_ttl"
      summary := "merge_policies forbid touches_trust_core=true and TTL > 2592000s (#171)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.pair_device_guard"
      summary := "Machine-extracted go2lean CanPairDevice enforces human-only and non-wearable visual_diff guard (#171)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.owner_playbook_guard"
      summary := "Machine-extracted go2lean CanConfigureOwnerPlaybook enforces human owner and biometric risk cliff (#171)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.merge_policy_guard"
      summary := "Machine-extracted go2lean CanConfigureMergePolicy enforces human owner, non-trust-core, diff>0, and <=30d TTL (#171)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.canPairDevice_refines"
      summary := "CanPairDevice agrees identically with LeanRein.SSOTIr.canPairDeviceSpec on arbitrary Go strings (#171)" }
  , { file := "spec/LeanRein/Proofs/Policy.lean"
      declName := "LeanRein.Policy.space_external_requires_both_egress_axes"
      summary := "External space egress requires inference_egress=cloud_allowed and channel_connector_egress!=none (#174)" }
  , { file := "spec/LeanRein/Proofs/Policy.lean"
      declName := "LeanRein.Policy.space_cloud_and_acp_forbid_worktree"
      summary := "external_cloud principals and official_harness_acp peers can never join a space with workspace_worktree (#174)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.space_external_egress_guard"
      summary := "Machine-extracted go2lean CanAllowExternalSpaceEgress enforces 2-axis external space egress (#174)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.space_join_member_guard"
      summary := "Machine-extracted go2lean CanJoinSpaceMember enforces active membership, 2-axis egress, and worktree isolation (#174)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.canJoinSpaceMember_refines"
      summary := "CanJoinSpaceMember agrees identically with LeanRein.SSOTIr.canJoinSpaceMemberSpec on arbitrary Go strings (#174)" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.editor_changed_iff"
      summary := "Nullable editor comparison equals Option inequality, including appointment and removal (#179)" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.editor_epoch_increases"
      summary := "A change of editor requires a strictly greater epoch (#179)" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.editor_epoch_nondecreasing"
      summary := "No editor update can decrease the epoch (#179)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.chain_editor_guard"
      summary := "The extracted Go editor guard satisfies its generated specification (#179)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.canSetChainEditor_refines"
      summary := "All Go editor decisions agree with the SSOT interpreter, including signed integer boundaries (#179)" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.round_insert_iff"
      summary := "Round creation requires the assigned chain editor, chain family and applicable family binding (#183)" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.round_connector_priority"
      summary := "A bound connector takes precedence over the recorded family (#183)" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.round_recorded_fallback"
      summary := "Without a connector the recorded family must match when present (#183)" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.round_without_binding"
      summary := "A matching editor and chain family suffice when neither binding exists (#183)" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.round_immutable"
      summary := "All updates of existing collaboration rounds are rejected (#183)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.verdict_guard"
      summary := "The extracted Go verdict satisfies its contract" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.verdict_refines"
      summary := "Go verdicts refine the Lean decision" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.verdict_requires_independent_reviewer"
      summary := "Only independent reviewers with matching family and no blocking findings can approve" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.signing_deadline"
      summary := "Signing and consumption have distinct deadline rules" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.collab_round_guard"
      summary := "The extracted Go round guard satisfies its generated contract (#183)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.canWriteCollabRound_refines"
      summary := "The extracted round decision agrees with the Lean interpreter for every input (#183)" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.recheck_published_failures_only"
      summary := "Only a failed download or hash mismatch stops a published release (#187)" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.recheck_agrees_with_approval"
      summary := "Every release recheck agrees with the release FSM and the original approval rule (#187)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.release_recheck_guard"
      summary := "The extracted Go recheck guard satisfies its generated contract (#187)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.shouldYankRelease_refines"
      summary := "The extracted Go recheck decision agrees with the Lean interpreter for all byte strings (#187)" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.recheck_result_exact"
      summary := "A release recheck changes both parent columns to yanked or preserves both (#187)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.release_recheck_result_guard"
      summary := "The extracted Go recheck result guard satisfies its generated contract (#187)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.matchesReleaseRecheck_refines"
      summary := "Go and Lean agree on both columns of every release recheck result (#187)" }
  , { file := "spec/LeanRein/RelationalSqlSpec.lean"
      declName := "LeanRein.RelationalSqlSpec.keyset_pagination_complete_and_unique"
      summary := "Keyset cursor pagination on ORDER BY updated_at DESC, id ASC reproduces the full sorted table with zero drops or duplicates (#175)" }
  , { file := "spec/LeanRein/RelationalSqlSpec.lean"
      declName := "LeanRein.RelationalSqlSpec.keyset_missing_id_tiebreak_drops_rows"
      summary := "Counterexample proof that omitting the id tie-breaker on equal updated_at timestamps drops rows (#175)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.finalized_total_guard"
      summary := "A finalized total requires cursor exhaustion without arithmetic overflow (#189)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.finalized_total_complete"
      summary := "The Go guard admits only the complete principal sum from one chain snapshot (#189)" }
  , { file := "spec/LeanRein/StatementAbort.lean"
      declName := "LeanRein.StatementAbort.rejected_restores_statement"
      summary := "A rejected cascade restores both stages and preserves earlier statements (#198)" }
  , { file := "spec/LeanRein/StatementAbort.lean"
      declName := "LeanRein.StatementAbort.allowed_writes_both"
      summary := "A permitted cascade updates both stages (#198)" }
  , { file := "spec/LeanRein/StatementAbort.lean"
      declName := "LeanRein.StatementAbort.rejected_can_continue"
      summary := "The transaction can accept a later statement and commit after a rejection (#198)" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.publication_timestamp_permanent"
      summary := "Every permitted update preserves the first publication time and the receipt freeze (#199)" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.first_publication_requires_stamp"
      summary := "The first publication and its timestamp must be recorded together (#199)" }
  , { file := "spec/LeanRein/SSOTIr.lean"
      declName := "LeanRein.SSOTIr.withdrawn_receipts_follow_history"
      summary := "After withdrawal the publication timestamp distinguishes published releases from abandoned drafts (#199)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.release_receipts_guard"
      summary := "The extracted Go receipt guard satisfies its generated contract (#199)" }
  , { file := "spec/LeanRein/Bridge/Policy.lean"
      declName := "LeanRein.Bridge.releaseReceiptsFrozen_refines"
      summary := "Go and Lean agree on receipt protection for all stage strings and timestamp flags (#199)" }
  ]

end LeanRein

-- ============================================================================
-- Compile-Time Theorem Existence, Kind (`ConstantInfo.thmInfo`) & Module Check
-- ============================================================================
open Lean in
run_meta do
  let env ← getEnv
  let parseDottedName (s : String) : Name :=
    (s.splitOn ".").foldl (fun acc part => Name.str acc part) Name.anonymous
  let fileToModule (f : String) : Except String Name := do
    if !f.startsWith "spec/" || !f.endsWith ".lean" then
      throw s!"invalid Lean proof file path '{f}' (expected 'spec/...lean')"
    let body := ((f.drop 5).dropEnd 5).toString
    pure ((body.splitOn "/").foldl (fun acc part => Name.str acc part) Name.anonymous)
  for ref in LeanRein.verifiedTheoremCatalog do
    let expectedMod ← match fileToModule ref.file with
      | .ok m => pure m
      | .error msg => throwError "verifiedTheoremCatalog: {msg}"
    let declName := parseDottedName ref.declName
    match env.find? declName with
    | none =>
      throwError "verifiedTheoremCatalog: theorem '{ref.declName}' does not exist in Lean environment"
    | some (ConstantInfo.thmInfo _) =>
      match env.getModuleIdxFor? declName with
      | some modIdx =>
        let actualMod := env.header.moduleNames[modIdx.toNat]!
        if actualMod != expectedMod then
          throwError "verifiedTheoremCatalog: theorem '{ref.declName}' is defined in '{actualMod}', expected '{expectedMod}' ({ref.file})"
      | none =>
        throwError "verifiedTheoremCatalog: theorem '{ref.declName}' has no owning module"
    | some _ =>
      throwError "verifiedTheoremCatalog: '{ref.declName}' exists but is NOT a theorem (ConstantInfo.thmInfo)"
