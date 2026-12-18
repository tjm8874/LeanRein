/-
  LeanRein v1.8.0 — SQLSchemaSSOT (#116, #118)
  Formal Lean 4 Single Source of Truth for SQLite kernel table/column contracts,
  ALL closed string CHECK enum domains (derived from `LeanRein.SSOTIr`), and
  security-critical trigger invariants (including Lean-generated FSM guards).
  Emitted to `config/sql_schema_contract.leanrein.json` by `lake exe leanrein-gen`
  and verified against live `db/schema.sql` (`PRAGMA table_info` + `sqlite_master`) in CI.
-/
import LeanRein.Constants
import LeanRein.SSOTIr

namespace LeanRein.SQLSchemaSSOT

structure TableContract where
  tableName       : String
  requiredColumns : List String
  deriving DecidableEq, Repr

structure EnumDomainContract where
  tableName     : String
  columnName    : String
  allowedValues : List String
  deriving DecidableEq, Repr

structure TriggerGuardContract where
  triggerName      : String
  tableName        : String
  timing           : String
  mustContainSQL   : List String
  deriving DecidableEq, Repr

/-- Derived directly from `LeanRein.SSOTIr.externalApprovalTargetKinds` (single source, #118). -/
def externalApprovalTargetKinds : List String :=
  LeanRein.SSOTIr.externalApprovalTargetKinds

/-- Security-critical table & column contracts verified against `PRAGMA table_info` in CI. -/
def criticalTableContracts : List TableContract :=
  [ { tableName := "runs"
      requiredColumns := ["run_id", "session_id", "requester_principal_id", "billing_project_id",
                          "tainted", "taint_class", "human_takeover", "status",
                          "max_budget_micro_usd", "loop_state_json", "started_at"] }
  , { tableName := "approvals"
      requiredColumns := ["approval_id", "project_id", "run_id", "run_id_audit",
                          "required_role", "action_scope", "decision_mode", "merge_policy_id",
                          "target_resource", "canonical_args_hash", "summary_sha256",
                          "risk_score_bps", "idle_expires_at", "hard_expires_at", "status",
                          "approved_via_device_id", "challenge_id", "auth_assurance",
                          "decided_by_principal", "consumed_by_effect_id"] }
  , { tableName := "external_effects"
      requiredColumns := ["effect_id", "project_id", "run_id", "run_id_audit",
                          "session_id_audit", "connector_id", "target_kind", "target_ref",
                          "canonical_req_sha256", "approval_id", "status", "updated_at"] }
  , { tableName := "automations"
      requiredColumns := ["automation_id", "project_id", "trigger_kind",
                          "max_budget_per_fire_micro_usd", "enabled"] }
  , { tableName := "usage_ledger"
      requiredColumns := ["reservation_id", "project_id", "run_id", "chain_id",
                          "automation_id", "accounting_day_utc",
                          "reserved_micro_usd", "settled_micro_usd", "state"] }
  , { tableName := "collab_chains"
      requiredColumns := ["chain_id", "project_id", "max_collab_hops", "chain_budget_micro_usd",
                          "reserved_micro_usd", "spent_micro_usd", "stage"] }
  , { tableName := "paired_devices"
      requiredColumns := ["device_id", "principal_id", "device_kind", "public_key_pem",
                          "biometric_capable", "visual_diff_capable", "last_sign_count", "status"] }
  , { tableName := "merge_policies"
      requiredColumns := ["policy_id", "project_id", "approved_by_principal",
                          "allowed_actions", "revoked", "expires_at"] }
  , { tableName := "events"
      requiredColumns := ["event_id", "session_id", "run_id", "kind", "taint_class",
                          "text_content", "created_at"] }
  , { tableName := "space_members"
      requiredColumns := ["session_id", "project_id", "principal_id", "consent_external_ai"] }
  , { tableName := "release_ledgers"
      requiredColumns := ["release_id", "project_id", "semver_tag", "approval_id",
                          "release_stage", "post_release_smoke_status"] }
  , { tableName := "release_asset_receipts"
      requiredColumns := ["release_id", "target_platform", "asset_sha256", "upload_status"] }
  ]

/-- Full registry of all 59 string CHECK enum domains derived directly from `LeanRein.SSOTIr` (#118). -/
def closedEnumContracts : List EnumDomainContract :=
  LeanRein.SSOTIr.allSchemaEnumDomains.map (fun d =>
    { tableName := d.tableName
      columnName := d.columnName
      allowedValues := d.allowedValues })

/-- Security-critical SQLite trigger guard contracts verified against live `sqlite_master`. -/
def criticalTriggerContracts : List TriggerGuardContract :=
  [ { triggerName := "runs_taint_monotonic"
      tableName := "runs"
      timing := "BEFORE UPDATE"
      mustContainSQL := ["CASE NEW.taint_class", "CASE OLD.taint_class", "RAISE(ABORT"] }
  , { triggerName := "topic_share_item_bounds_upd"
      tableName := "topic_share_items"
      timing := "BEFORE UPDATE"
      mustContainSQL := ["e.session_id = ts.source_session_id", "ts.project_id = NEW.project_id", "e.event_id <= ts.frozen_max_event_id", "RAISE(ABORT"] }
  , { triggerName := "topic_share_item_bounds_ins"
      tableName := "topic_share_items"
      timing := "BEFORE INSERT"
      mustContainSQL := ["e.session_id = ts.source_session_id", "ts.project_id = NEW.project_id", "e.event_id <= ts.frozen_max_event_id", "RAISE(ABORT"] }
  , { triggerName := "ai_peer_requires_connector_upd"
      tableName := "principals"
      timing := "BEFORE UPDATE"
      mustContainSQL := ["peer_connectors", "enabled", "trust_zone", "RAISE(ABORT"] }
  , { triggerName := "ai_peer_requires_connector_ins"
      tableName := "principals"
      timing := "BEFORE INSERT"
      mustContainSQL := ["peer_connectors", "enabled", "trust_zone", "RAISE(ABORT"] }
  , { triggerName := "acp_owner_must_be_human_upd"
      tableName := "peer_connectors"
      timing := "BEFORE UPDATE"
      mustContainSQL := ["owner_principal_id", "human", "RAISE(ABORT"] }
  , { triggerName := "acp_owner_must_be_human_ins"
      tableName := "peer_connectors"
      timing := "BEFORE INSERT"
      mustContainSQL := ["owner_principal_id", "human", "RAISE(ABORT"] }
  , { triggerName := "ai_peer_no_admin_upd"
      tableName := "project_members"
      timing := "BEFORE UPDATE"
      mustContainSQL := ["admin", "human", "project_members", "RAISE(ABORT"] }
  , { triggerName := "ai_peer_no_admin_ins"
      tableName := "project_members"
      timing := "BEFORE INSERT"
      mustContainSQL := ["admin", "human", "project_members", "RAISE(ABORT"] }
  , { triggerName := "project_last_owner_guard_upd"
      tableName := "project_members"
      timing := "BEFORE UPDATE"
      mustContainSQL := ["OLD.project_id", "owner", "RAISE(ABORT"] }
  , { triggerName := "project_last_owner_guard_del"
      tableName := "project_members"
      timing := "BEFORE DELETE"
      mustContainSQL := ["OLD.project_id", "owner", "RAISE(ABORT"] }
  , { triggerName := "external_effects_consume_approval"
      tableName := "external_effects"
      timing := "AFTER INSERT"
      mustContainSQL :=
        [ "NEW.run_id IS NOT NULL AND NEW.run_id != NEW.run_id_audit"
        , String.intercalate "," ((LeanRein.SSOTIr.targetKindDomain.filter (·.isExternalApproval)).map (fun k => "'" ++ k.wire ++ "'"))
        , "r.run_id IN (NEW.run_id, NEW.run_id_audit)"
        , "a.canonical_args_hash != ''"
        , "a.canonical_args_hash = NEW.canonical_req_sha256"
        , "RAISE(ABORT"
        ] }
  , { triggerName := "approvals_human_role_guard_ins"
      tableName := "approvals"
      timing := "BEFORE INSERT"
      mustContainSQL := ["principal_kind", "hardware_biometric_visual_diff", "delegated_policy", "consumed_by_approval_id IS NULL", "RAISE(ABORT"] }
  , { triggerName := "approvals_human_role_guard_upd"
      tableName := "approvals"
      timing := "BEFORE UPDATE"
      mustContainSQL := ["principal_kind", "hardware_biometric_visual_diff", "delegated_policy", "consumed_by_approval_id IS NULL", "RAISE(ABORT"] }
  , { triggerName := "release_ledger_guard_ins"
      tableName := "release_ledgers"
      timing := "BEFORE INSERT"
      mustContainSQL := ["scm_release", "smoke_verified", "< 5", "RAISE(ABORT", "published_at IS NOT NULL", "cannot be replaced"] }
  , { triggerName := "release_ledger_guard_upd"
      tableName := "release_ledgers"
      timing := "BEFORE UPDATE"
      mustContainSQL := ["scm_release", "smoke_verified", "< 5", "NEW.published_at IS NOT OLD.published_at",
        "NEW.release_id IS NOT OLD.release_id", "cannot be replaced", "RAISE(ABORT"] }
  , { triggerName := "release_ledger_after_publish_del_guard"
      tableName := "release_ledgers"
      timing := "BEFORE DELETE"
      mustContainSQL := ["OLD.published_at IS NOT NULL", "RAISE(ABORT"] }
  , { triggerName := "release_receipt_after_publish_guard"
      tableName := "release_asset_receipts"
      timing := "BEFORE UPDATE"
      mustContainSQL := ["OLD.release_id", "NEW.release_id", "l.published_at IS NOT NULL", "RAISE(ABORT"] }
  , { triggerName := "release_receipt_after_publish_del_guard"
      tableName := "release_asset_receipts"
      timing := "BEFORE DELETE"
      mustContainSQL := ["OLD.release_id", "l.published_at IS NOT NULL", "RAISE(ABORT"] }
  , { triggerName := "release_receipt_after_publish_ins_guard"
      tableName := "release_asset_receipts"
      timing := "BEFORE INSERT"
      mustContainSQL := ["NEW.release_id", "l.published_at IS NOT NULL", "RAISE(ABORT"] }
  , { triggerName := "release_recheck_auto_yank"
      tableName := "release_rechecks"
      timing := "AFTER INSERT"
      mustContainSQL := ["WHEN NEW.check_status != 'passed'", "release_stage = 'yanked'",
        "post_release_smoke_status = 'yanked'", "WHERE release_id = NEW.release_id AND release_stage = 'published'"] }
  , { triggerName := "runs_status_fsm_guard"
      tableName := "runs"
      timing := "BEFORE UPDATE"
      mustContainSQL := ["OLD.status != NEW.status", "reconcile_required", "RAISE(ABORT"] }
  , { triggerName := "approvals_status_fsm_guard"
      tableName := "approvals"
      timing := "BEFORE UPDATE"
      mustContainSQL := ["OLD.status != NEW.status", "pending", "RAISE(ABORT"] }
  , { triggerName := "external_effects_status_fsm_guard"
      tableName := "external_effects"
      timing := "BEFORE UPDATE"
      mustContainSQL := ["OLD.status != NEW.status", "reconcile_required", "RAISE(ABORT"] }
  , { triggerName := "usage_ledger_state_fsm_guard"
      tableName := "usage_ledger"
      timing := "BEFORE UPDATE"
      mustContainSQL := ["OLD.state != NEW.state", "reserved", "RAISE(ABORT"] }
  , { triggerName := "verdict_guard_ins"
      tableName := "review_verdicts"
      timing := "BEFORE INSERT"
      mustContainSQL := ["sm.collab_role", "lead_principal_id", "pc.model_family", "rmf.model_family", "RAISE(ABORT"] }
  , { triggerName := "verdict_guard_upd"
      tableName := "review_verdicts"
      timing := "BEFORE UPDATE"
      mustContainSQL := ["sm.collab_role", "lead_principal_id", "pc.model_family", "rmf.model_family", "RAISE(ABORT"] }
  , { triggerName := "runs_initial_guard"
      tableName := "runs"
      timing := "BEFORE INSERT"
      mustContainSQL := ["queued", "RAISE(ABORT"] }
  , { triggerName := "approvals_initial_guard"
      tableName := "approvals"
      timing := "BEFORE INSERT"
      mustContainSQL := ["pending", "RAISE(ABORT"] }
  , { triggerName := "external_effects_initial_guard"
      tableName := "external_effects"
      timing := "BEFORE INSERT"
      mustContainSQL := ["prepared", "RAISE(ABORT"] }
  , { triggerName := "runs_identity_guard"
      tableName := "runs"
      timing := "BEFORE UPDATE"
      mustContainSQL := ["idempotency_key", "RAISE(ABORT"] }
  , { triggerName := "approvals_binding_guard"
      tableName := "approvals"
      timing := "BEFORE UPDATE"
      mustContainSQL := ["consumed_by_effect_id", "RAISE(ABORT"] }
  , { triggerName := "external_effects_binding_guard"
      tableName := "external_effects"
      timing := "BEFORE UPDATE"
      mustContainSQL := ["external_receipt_id", "RAISE(ABORT"] }
  , { triggerName := "release_claim_approval"
      tableName := "release_ledgers"
      timing := "AFTER INSERT"
      mustContainSQL := ["consumed_by_effect_id", "RAISE(ABORT"] }
  , { triggerName := "merge_queue_requires_approval_ins"
      tableName := "merge_queue"
      timing := "AFTER INSERT"
      mustContainSQL := ["a.hard_expires_at > unixepoch()", "RAISE(ABORT"] }
  , { triggerName := "merge_queue_requires_approval_upd"
      tableName := "merge_queue"
      timing := "AFTER UPDATE"
      mustContainSQL := ["a.hard_expires_at > unixepoch()", "RAISE(ABORT"] }
  , { triggerName := "external_effects_joint_guard"
      tableName := "external_effects"
      timing := "BEFORE UPDATE"
      mustContainSQL := ["external_receipt_id","reconcile_required","refunded","RAISE(ABORT"] }
  , { triggerName := "usage_ledger_joint_invariant_guard_ins"
      tableName := "usage_ledger"
      timing := "BEFORE INSERT"
      mustContainSQL := ["settled_unknown:", "reconciled:", "reconcile_required", "RAISE(ABORT"] }
  , { triggerName := "usage_ledger_joint_invariant_guard"
      tableName := "usage_ledger"
      timing := "BEFORE UPDATE"
      mustContainSQL := ["NEW.settled_micro_usd > NEW.reserved_micro_usd", "external_effects", "RAISE(ABORT"] }
  , { triggerName := "release_ledgers_stage_fsm_guard"
      tableName := "release_ledgers"
      timing := "BEFORE UPDATE"
      mustContainSQL := ["OLD.release_stage != NEW.release_stage", "published", "yanked", "RAISE(ABORT"] }
  , { triggerName := "merge_queue_status_fsm_guard"
      tableName := "merge_queue"
      timing := "BEFORE UPDATE"
      mustContainSQL := ["OLD.status != NEW.status", "queued", "merged", "RAISE(ABORT"] }
  , { triggerName := "collab_chains_stage_fsm_guard"
      tableName := "collab_chains"
      timing := "BEFORE UPDATE"
      mustContainSQL := ["OLD.stage != NEW.stage", "scouting", "completed", "RAISE(ABORT"] }
  , { triggerName := "peer_dispatch_egress_guard_ins"
      tableName := "external_effects"
      timing := "BEFORE INSERT"
      mustContainSQL := ["c.enabled = 1", "p.channel_connector_egress", "p.inference_egress", "r.requester_principal_id = c.owner_principal_id", "RAISE(ABORT"] }
  , { triggerName := "peer_dispatch_egress_guard_upd"
      tableName := "external_effects"
      timing := "BEFORE UPDATE"
      mustContainSQL := ["OLD.status", "NEW.canonical_req_sha256 IS OLD.canonical_req_sha256", "c.enabled = 1", "RAISE(ABORT"] }
  , { triggerName := "paired_device_guard_ins"
      tableName := "paired_devices"
      timing := "BEFORE INSERT"
      mustContainSQL := ["principal_kind", "biometric_wearable", "visual_diff_capable", "RAISE(ABORT"] }
  , { triggerName := "paired_device_guard_upd"
      tableName := "paired_devices"
      timing := "BEFORE UPDATE"
      mustContainSQL := ["principal_kind", "biometric_wearable", "visual_diff_capable", "RAISE(ABORT"] }
  , { triggerName := "owner_playbook_guard_ins"
      tableName := "owner_playbooks"
      timing := "BEFORE INSERT"
      mustContainSQL := ["principal_kind", "project_members", "2500", "8999", "RAISE(ABORT"] }
  , { triggerName := "owner_playbook_guard_upd"
      tableName := "owner_playbooks"
      timing := "BEFORE UPDATE"
      mustContainSQL := ["principal_kind", "project_members", "2500", "8999", "RAISE(ABORT"] }
  , { triggerName := "merge_policy_owner_only_ins"
      tableName := "merge_policies"
      timing := "BEFORE INSERT"
      mustContainSQL := ["principal_kind", "project_members", "2592000", "RAISE(ABORT"] }
  , { triggerName := "merge_policy_owner_only_upd"
      tableName := "merge_policies"
      timing := "BEFORE UPDATE"
      mustContainSQL := ["NEW.revoked = 0", "principal_kind", "2592000", "RAISE(ABORT"] }
  , { triggerName := "owner_change_revokes_merge_policies"
      tableName := "project_members"
      timing := "AFTER UPDATE"
      mustContainSQL := ["OLD.role = 'owner'", "UPDATE merge_policies SET revoked = 1"] }
  , { triggerName := "space_member_guard_ins"
      tableName := "space_members"
      timing := "BEFORE INSERT"
      mustContainSQL := ["project_members", "external_cloud", "cloud_allowed", "workspace_worktree", "official_harness_acp", "RAISE(ABORT"] }
  , { triggerName := "space_member_guard_upd"
      tableName := "space_members"
      timing := "BEFORE UPDATE"
      mustContainSQL := ["project_members", "external_cloud", "cloud_allowed", "workspace_worktree", "official_harness_acp", "RAISE(ABORT"] }
  , { triggerName := "revoke_cascades_space_members"
      tableName := "project_members"
      timing := "AFTER UPDATE"
      mustContainSQL := ["NEW.role = 'revoked'", "DELETE FROM space_members"] }
  , { triggerName := "project_egress_downgrade_evicts_external"
      tableName := "projects"
      timing := "AFTER UPDATE"
      mustContainSQL := ["cloud_allowed", "DELETE FROM space_members", "canceled_before_dispatch"] }
  , { triggerName := "consent_revocation_cancels_prepared_peer_dispatch"
      tableName := "space_members"
      timing := "AFTER UPDATE"
      mustContainSQL := ["OLD.consent_external_ai = 1 AND NEW.consent_external_ai = 0", "canceled_before_dispatch"] }
  , { triggerName := "paired_devices_status_fsm_guard"
      tableName := "paired_devices"
      timing := "BEFORE UPDATE"
      mustContainSQL := ["OLD.status != NEW.status", "active", "revoked", "RAISE(ABORT"] }
  ]

/-! ## Formal SQL Schema SSOT Theorems -/

theorem sql_ssot_external_kinds_complete :
    externalApprovalTargetKinds.length = 9 ∧
    externalApprovalTargetKinds.contains "webhook_send" = true ∧
    externalApprovalTargetKinds.contains "peer_dispatch" = true ∧
    externalApprovalTargetKinds.contains "scm_pr" = true ∧
    externalApprovalTargetKinds.contains "scm_push" = true ∧
    externalApprovalTargetKinds.contains "voice_send" = true := by
  decide

theorem sql_ssot_critical_tables_and_triggers_nonempty :
    criticalTableContracts.length = 12 ∧
    closedEnumContracts.length = 59 ∧
    criticalTriggerContracts.length = 57 ∧
    criticalTableContracts.all (fun t => t.requiredColumns.length > 0) = true ∧
    criticalTriggerContracts.all (fun t => t.mustContainSQL.length > 0) = true := by
  decide

end LeanRein.SQLSchemaSSOT
