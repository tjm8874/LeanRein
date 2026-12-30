/-
  LeanRein v1.8.0 — SSOTIr (#116, #118)
  Single Source of Truth Intermediate Representation (IR) for:
  1. Closed Enum Domains (`taint_class` + rank, `target_kind` + `isExternalApproval`,
     `action_scope`, and every string `CHECK (col IN (...))` column in `db/schema.sql`),
  2. Finite State Machines (`runs.status`, `approvals.status`, `external_effects.status`)
     with exact transition tables, terminal/frozen sets, and formal `decide` proofs,
  3. Deterministic Go (`internal/policy/machines_gen.go`) and SQLite trigger DDL
     (`-- BEGIN LEAN-GENERATED SSOT TRIGGERS` in `db/schema.sql`) generators.
-/

import LeanRein.SessionRun
import LeanRein.McpBoundary
import LeanRein.ProtocolComposition
import LeanRein.StreamReplayLts
import LeanRein.LoopGuards
import LeanRein.ApprovalAcl
import LeanRein.ReplayAudit

namespace LeanRein.SSOTIr

/-! ## 1. Unified Enum Domains (#118) -/

structure RankedValue where
  wire : String
  rank : Nat
  deriving DecidableEq, Repr

structure TargetKindSpec where
  wire               : String
  isExternalApproval : Bool
  deriving DecidableEq, Repr

structure SchemaEnumDomain where
  tableName     : String
  columnName    : String
  allowedValues : List String
  deriving DecidableEq, Repr

/-- Single source of truth for `taint_class` wire values and monotonic rank ordering. -/
def taintClassDomain : List RankedValue :=
  [ { wire := "none",        rank := 0 }
  , { wire := "repo_pinned", rank := 1 }
  , { wire := "external",    rank := 2 }
  ]

def taintClassValues : List String :=
  taintClassDomain.map (·.wire)

def taintRankOf (s : String) : Nat :=
  match taintClassDomain.find? (fun v => v.wire == s) with
  | some v => v.rank
  | none   => 2

/-- Single source of truth for `external_effects.target_kind` and external approval gating. -/
def targetKindDomain : List TargetKindSpec :=
  [ { wire := "channel_reply",   isExternalApproval := true  }
  , { wire := "channel_forward", isExternalApproval := true  }
  , { wire := "voice_send",      isExternalApproval := true  }
  , { wire := "scm_issue",       isExternalApproval := true  }
  , { wire := "scm_push",        isExternalApproval := true  }
  , { wire := "scm_pr",          isExternalApproval := true  }
  , { wire := "scm_merge",       isExternalApproval := false }
  , { wire := "scm_release",     isExternalApproval := false }
  , { wire := "peer_dispatch",   isExternalApproval := true  }
  , { wire := "connector_write", isExternalApproval := true  }
  , { wire := "webhook_send",    isExternalApproval := true  }
  ]

def allTargetKinds : List String :=
  targetKindDomain.map (·.wire)

def externalApprovalTargetKinds : List String :=
  (targetKindDomain.filter (·.isExternalApproval)).map (·.wire)

def isExternalApprovalTargetKind (s : String) : Bool :=
  externalApprovalTargetKinds.contains s

/-- Single source of truth for `approvals.action_scope`. -/
def actionScopeValues : List String :=
  [ "tool_call", "channel_forward", "peer_egress"
  , "scm_issue", "scm_push", "scm_pr", "scm_merge"
  , "scm_release", "trust_core_override", "memory_quarantine"
  ]

/-! ## 2. Finite State Machine IR (#116) -/

structure StateMachine where
  name           : String
  tableName      : String
  columnName     : String
  triggerName    : String
  goPrefix       : String
  states         : List String
  terminalStates : List String
  frozenStates   : List String
  transitions    : List (String × String)
  deriving DecidableEq, Repr

def StateMachine.canTransition (m : StateMachine) (fromS toS : String) : Bool :=
  m.transitions.contains (fromS, toS)

def StateMachine.isTerminal (m : StateMachine) (s : String) : Bool :=
  m.terminalStates.contains s

def StateMachine.canStep (m : StateMachine) (s : String) : Bool :=
  m.states.contains s && !(m.frozenStates.contains s)

def StateMachine.wf (m : StateMachine) : Bool :=
  m.terminalStates.all (fun s => m.states.contains s) &&
  m.frozenStates.all (fun s => m.states.contains s) &&
  m.terminalStates.all (fun s => m.frozenStates.contains s) &&
  m.transitions.all (fun p =>
    m.states.contains p.1 && m.states.contains p.2 && !(m.terminalStates.contains p.1))

/-- `runs.status` FSM (#116 Owner Spec Decision: `reconcile_required` may ONLY
    transition to `cancelled`, and cannot be stepped). -/
def runsFSM : StateMachine :=
  { name := "runs"
    tableName := "runs"
    columnName := "status"
    triggerName := "runs_status_fsm_guard"
    goPrefix := "Run"
    states :=
      [ "queued", "running", "waiting_approval", "waiting_human_browser"
      , "reconcile_required", "completed", "cancelled", "failed"
      ]
    terminalStates := ["completed", "cancelled", "failed"]
    frozenStates := ["reconcile_required", "completed", "cancelled", "failed"]
    transitions :=
      [ ("queued", "running"), ("queued", "waiting_approval"), ("queued", "waiting_human_browser")
      , ("queued", "reconcile_required"), ("queued", "completed"), ("queued", "cancelled"), ("queued", "failed")
      , ("running", "running"), ("running", "waiting_approval"), ("running", "waiting_human_browser")
      , ("running", "reconcile_required"), ("running", "completed"), ("running", "cancelled"), ("running", "failed")
      , ("waiting_approval", "running"), ("waiting_approval", "waiting_approval"), ("waiting_approval", "waiting_human_browser")
      , ("waiting_approval", "reconcile_required"), ("waiting_approval", "completed"), ("waiting_approval", "cancelled"), ("waiting_approval", "failed")
      , ("waiting_human_browser", "running"), ("waiting_human_browser", "waiting_approval"), ("waiting_human_browser", "waiting_human_browser")
      , ("waiting_human_browser", "reconcile_required"), ("waiting_human_browser", "completed"), ("waiting_human_browser", "cancelled"), ("waiting_human_browser", "failed")
      , ("reconcile_required", "cancelled")
      ]
  }

/-- `approvals.status` FSM: only `pending` may transition to a terminal decision. -/
def approvalsFSM : StateMachine :=
  { name := "approvals"
    tableName := "approvals"
    columnName := "status"
    triggerName := "approvals_status_fsm_guard"
    goPrefix := "Approval"
    states := ["pending", "approved", "rejected", "expired"]
    terminalStates := ["approved", "rejected", "expired"]
    frozenStates := ["approved", "rejected", "expired"]
    transitions :=
      [ ("pending", "approved")
      , ("pending", "rejected")
      , ("pending", "expired")
      ]
  }

/-- `external_effects.status` FSM: terminal states (`canceled_before_dispatch`, `confirmed`,
    `failed`) are strictly absorbing; `reconcile_required` resolves only to `confirmed` or `failed`. -/
def externalEffectsFSM : StateMachine :=
  { name := "external_effects"
    tableName := "external_effects"
    columnName := "status"
    triggerName := "external_effects_status_fsm_guard"
    goPrefix := "Effect"
    states :=
      [ "prepared", "canceled_before_dispatch", "dispatched_unknown"
      , "confirmed", "failed", "reconcile_required"
      ]
    terminalStates := ["canceled_before_dispatch", "confirmed", "failed"]
    frozenStates := ["canceled_before_dispatch", "confirmed", "failed"]
    transitions :=
      [ ("prepared", "canceled_before_dispatch")
      , ("prepared", "dispatched_unknown")
      , ("prepared", "confirmed")
      , ("prepared", "failed")
      , ("prepared", "reconcile_required")
      , ("dispatched_unknown", "confirmed")
      , ("dispatched_unknown", "failed")
      , ("dispatched_unknown", "reconcile_required")
      , ("dispatched_unknown", "canceled_before_dispatch")
      , ("reconcile_required", "confirmed")
      , ("reconcile_required", "failed")
      ]
  }

/-- `usage_ledger.state` FSM (#134): only `reserved` may transition to a terminal
    settlement or refund state; `settled`, `settled_uncancelable_unknown`, and `refunded`
    are strictly absorbing. -/
def usageLedgerFSM : StateMachine :=
  { name := "usage_ledger"
    tableName := "usage_ledger"
    columnName := "state"
    triggerName := "usage_ledger_state_fsm_guard"
    goPrefix := "Usage"
    states := ["reserved", "settled", "settled_uncancelable_unknown", "refunded"]
    terminalStates := ["settled", "settled_uncancelable_unknown", "refunded"]
    frozenStates := ["settled", "settled_uncancelable_unknown", "refunded"]
    transitions :=
      [ ("reserved", "settled")
      , ("reserved", "settled_uncancelable_unknown")
      , ("reserved", "refunded")
      ]
  }

/-- `release_ledgers.release_stage` FSM (#147): monotonic forward pipeline; `published` may
    only transition to `yanked`, and `yanked` is strictly absorbing. -/
def releaseStagesFSM : StateMachine :=
  { name := "release_ledgers"
    tableName := "release_ledgers"
    columnName := "release_stage"
    triggerName := "release_ledgers_stage_fsm_guard"
    goPrefix := "ReleaseStage"
    states := ["merged", "tagged", "assets_uploading", "smoke_verifying", "published", "yanked"]
    terminalStates := ["yanked"]
    frozenStates := ["yanked"]
    transitions :=
      [ ("merged", "tagged"), ("merged", "assets_uploading"), ("merged", "smoke_verifying"), ("merged", "published"), ("merged", "yanked")
      , ("tagged", "assets_uploading"), ("tagged", "smoke_verifying"), ("tagged", "published"), ("tagged", "yanked")
      , ("assets_uploading", "smoke_verifying"), ("assets_uploading", "published"), ("assets_uploading", "yanked")
      , ("smoke_verifying", "published"), ("smoke_verifying", "yanked")
      , ("published", "yanked")
      ]
  }

/-- `merge_queue.status` FSM (#147): `queued`/`verifying` progress to `merged` or `aborted`;
    terminal states `merged` and `aborted` are strictly absorbing. -/
def mergeQueueFSM : StateMachine :=
  { name := "merge_queue"
    tableName := "merge_queue"
    columnName := "status"
    triggerName := "merge_queue_status_fsm_guard"
    goPrefix := "MergeQueue"
    states := ["queued", "verifying", "merged", "aborted"]
    terminalStates := ["merged", "aborted"]
    frozenStates := ["merged", "aborted"]
    transitions :=
      [ ("queued", "verifying"), ("queued", "merged"), ("queued", "aborted")
      , ("verifying", "merged"), ("verifying", "aborted")
      ]
  }

/-- `collab_chains.stage` FSM (#147): active workflow stages may advance or pause at
    `waiting_human_checkpoint`; terminal stages `completed` and `aborted` are strictly absorbing. -/
def collabChainsFSM : StateMachine :=
  { name := "collab_chains"
    tableName := "collab_chains"
    columnName := "stage"
    triggerName := "collab_chains_stage_fsm_guard"
    goPrefix := "CollabChain"
    states :=
      [ "scouting", "drafting", "parallel_review", "synthesizing"
      , "gate_verifying", "waiting_human_checkpoint", "completed", "aborted"
      ]
    terminalStates := ["completed", "aborted"]
    frozenStates := ["completed", "aborted"]
    transitions :=
      [ ("scouting", "scouting"), ("scouting", "drafting"), ("scouting", "parallel_review"), ("scouting", "synthesizing"), ("scouting", "gate_verifying"), ("scouting", "waiting_human_checkpoint"), ("scouting", "completed"), ("scouting", "aborted")
      , ("drafting", "scouting"), ("drafting", "drafting"), ("drafting", "parallel_review"), ("drafting", "synthesizing"), ("drafting", "gate_verifying"), ("drafting", "waiting_human_checkpoint"), ("drafting", "completed"), ("drafting", "aborted")
      , ("parallel_review", "scouting"), ("parallel_review", "drafting"), ("parallel_review", "parallel_review"), ("parallel_review", "synthesizing"), ("parallel_review", "gate_verifying"), ("parallel_review", "waiting_human_checkpoint"), ("parallel_review", "completed"), ("parallel_review", "aborted")
      , ("synthesizing", "scouting"), ("synthesizing", "drafting"), ("synthesizing", "parallel_review"), ("synthesizing", "synthesizing"), ("synthesizing", "gate_verifying"), ("synthesizing", "waiting_human_checkpoint"), ("synthesizing", "completed"), ("synthesizing", "aborted")
      , ("gate_verifying", "scouting"), ("gate_verifying", "drafting"), ("gate_verifying", "parallel_review"), ("gate_verifying", "synthesizing"), ("gate_verifying", "gate_verifying"), ("gate_verifying", "waiting_human_checkpoint"), ("gate_verifying", "completed"), ("gate_verifying", "aborted")
      , ("waiting_human_checkpoint", "scouting"), ("waiting_human_checkpoint", "drafting"), ("waiting_human_checkpoint", "parallel_review"), ("waiting_human_checkpoint", "synthesizing"), ("waiting_human_checkpoint", "gate_verifying"), ("waiting_human_checkpoint", "waiting_human_checkpoint"), ("waiting_human_checkpoint", "completed"), ("waiting_human_checkpoint", "aborted")
      ]
  }

/-- Paired devices status FSM (`paired_devices.status`, #151):
    `revoked` is strictly absorbing (`revoked -> active` un-revocation is impossible). -/
def pairedDevicesFSM : StateMachine :=
  { name := "paired_devices"
    tableName := "paired_devices"
    columnName := "status"
    triggerName := "paired_devices_status_fsm_guard"
    goPrefix := "PairedDeviceStatus"
    states := ["active", "revoked"]
    terminalStates := ["revoked"]
    frozenStates := ["revoked"]
    transitions := [("active", "revoked")]
  }

/-- Enrolled hardware biometric device kinds eligible for hardware attestation (#151). -/
def hardwareBiometricDeviceKinds : List String :=
  ["biometric_wearable", "smartphone_pwa"]

def allStateMachines : List StateMachine :=
  [runsFSM, approvalsFSM, externalEffectsFSM, usageLedgerFSM, releaseStagesFSM, mergeQueueFSM, collabChainsFSM, pairedDevicesFSM]

/-! #162. One set of peer rules, interpreted as Boolean decisions, Go and SQL.
    The effect status FSM remains a separate, conjunctive check. -/
structure PeerOps (α β : Type) where
  both : α → α → α
  either : α → α → α
  neg : α → α
  eq : β → String → α
  same : β → β → α

def peerBool {β} [DecidableEq β] (wire : String → β) : PeerOps Bool β :=
  ⟨(· && ·), (· || ·), (!·), fun x y => decide (x = wire y), fun x y => decide (x = y)⟩

def peerCloud := "external_cloud"

def peerAuthKinds := ["api_key", "oauth2", "mtls", "hmac", "vendor_cli_login", "none_loopback"]

def isValidPeerConnectorSpec {α β} (o : PeerOps α β) (transport zone auth owner : β) : α :=
  let cloud := o.eq zone peerCloud
  let lan := o.eq zone "trusted_lan"
  let vendor := o.both (o.either (o.eq transport "vendor_api") (o.eq transport "a2a")) cloud
  let acp := o.both (o.eq transport "official_harness_acp")
    (o.both cloud (o.both (o.neg (o.eq owner "")) (o.eq auth "vendor_cli_login")))
  let gateway := o.both (o.eq transport "signed_gateway") (o.either lan cloud)
  let localPeer := o.both (o.eq transport "local")
    (o.either lan (o.both (o.eq zone "loopback") (o.eq auth "none_loopback")))
  let validAuth := peerAuthKinds.tail.foldl (fun acc a => o.either acc (o.eq auth a))
    (o.eq auth peerAuthKinds.head!)
  o.both validAuth (o.either (o.either vendor acp) (o.either gateway localPeer))

def canPreparePeerDispatchEgress {α β} (o : PeerOps α β) (enabled : α)
    (transport zone inference channel runID requester owner : β) : α :=
  let project := o.both (o.eq inference "cloud_allowed")
    (o.either (o.eq channel "allowlisted") (o.eq channel "standard"))
  let owned := o.both (o.neg (o.eq runID ""))
    (o.both (o.neg (o.eq owner "")) (o.same requester owner))
  o.both enabled (o.both (o.either (o.neg (o.eq zone peerCloud)) project)
    (o.either (o.neg (o.eq transport "official_harness_acp")) owned))

def canUpdatePeerDispatchEgress {α β} (o : PeerOps α β) (prev next : β)
    (unchanged eligible : α) : α :=
  let inFlight := fun s => o.either (o.eq s "dispatched_unknown") (o.eq s "reconcile_required")
  let settle := o.both (inFlight prev) (o.either (inFlight next) (o.eq next "confirmed"))
  let abort := o.either (o.eq next "failed") (o.eq next "canceled_before_dispatch")
  o.both unchanged (o.either abort (o.either settle eligible))

private def peerSyntax (sql : Bool) : PeerOps String String :=
  let bin := fun (op a b : String) => "(" ++ a ++ op ++ b ++ ")"
  let eq := if sql then " = " else " == "
  let q := if sql then "'" else "\""
  ⟨bin (if sql then " AND " else " && "), bin (if sql then " OR " else " || "),
   fun a => (if sql then "NOT (" else "!(") ++ a ++ ")", fun a b => a ++ eq ++ q ++ b ++ q, bin eq⟩

private def peerGo (name args expr : String) : String :=
  "//lean:ensures result == " ++ expr ++ "\nfunc " ++ name ++ "(" ++ args ++ ") bool {\n" ++
  "\tif " ++ expr ++ " {\n\t\treturn true\n\t}\n\treturn false\n}\n"

/-! #187. A missing download fails the smoke check. A readable asset with a
    different hash fails the checksum check. Both failures stop a published release. -/
structure ReleaseRecheck where
  wire : String
  smokePassed : Bool
  checksumMatch : Bool

def releaseRechecks : List ReleaseRecheck :=
  [ ⟨"passed", true, true⟩, ⟨"hash_mismatch", true, false⟩,
    ⟨"download_failed", false, true⟩ ]

def ReleaseRecheck.passed (r : ReleaseRecheck) := r.smokePassed && r.checksumMatch
def recheckSource := "published"
def recheckTarget := "yanked"

def shouldYankReleaseSpec {α β} (o : PeerOps α β) (stage status : β) : α :=
  let failures := (releaseRechecks.filter (fun r => !r.passed)).map (·.wire)
  let failed := failures.tail.foldl (fun acc s => o.either acc (o.eq status s))
    (o.eq status failures.head!)
  o.both (o.eq stage recheckSource) failed

def recheckNextStage (stage status : String) : String :=
  if shouldYankReleaseSpec (peerBool id) stage status then recheckTarget else stage

private def releaseStatus (stage : String) : ApprovalAcl.ReleaseStatus :=
  match stage with
  | "published" => .published
  | "yanked" => .yanked
  | "smoke_verifying" => .verifying
  | _ => .draft

theorem recheck_published_failures_only (stage status : String) :
    shouldYankReleaseSpec (peerBool id) stage status = true ↔
      stage = "published" ∧ (status = "hash_mismatch" ∨ status = "download_failed") := by
  change (decide (stage = "published") && (decide (status = "hash_mismatch") ||
    decide (status = "download_failed"))) = true ↔ _
  simp

/-- Check the exact wire transition, its FSM edge, and the original abstract
    post-release rule, including all four pre-publication stages. -/
theorem recheck_agrees_with_approval :
    releaseStagesFSM.states.all (fun stage => releaseRechecks.all (fun r =>
      let next := recheckNextStage stage r.wire
      (next == if stage == "published" && !r.passed then "yanked" else stage) &&
      (next == stage || releaseStagesFSM.canTransition stage next) &&
      decide (releaseStatus next =
        ApprovalAcl.applyPostReleaseRecheck (releaseStatus stage) r.smokePassed r.checksumMatch))) = true := by
  decide

/-- The trigger must update both columns or preserve both, including the smoke
    status of an already withdrawn release. -/
def recheckResultSpec {α β} (o : PeerOps α β) (yank : α)
    (prevStage prevSmoke stage smoke : β) : α :=
  o.either (o.both yank (o.both (o.eq stage recheckTarget) (o.eq smoke recheckTarget)))
    (o.both (o.neg yank) (o.both (o.same stage prevStage) (o.same smoke prevSmoke)))

theorem recheck_result_exact (yank : Bool) (prevStage prevSmoke stage smoke : String) :
    recheckResultSpec (peerBool id) yank prevStage prevSmoke stage smoke = true ↔
      (stage, smoke) = if yank then ("yanked", "yanked") else (prevStage, prevSmoke) := by
  cases yank <;> simp [recheckResultSpec, peerBool, recheckTarget]

def renderRecheckGo : String :=
  peerGo "ShouldYankRelease" "stage, status string"
    (shouldYankReleaseSpec (peerSyntax false) "stage" "status") ++ "\n" ++
  peerGo "MatchesReleaseRecheck" "yank bool, prevStage, prevSmoke, stage, smoke string"
    (recheckResultSpec (peerSyntax false) "yank" "prevStage" "prevSmoke" "stage" "smoke")

/-- The closed NOT NULL CHECK domain lets SQL exclude successes. Keep the exact
    sqlite_master text installed by previous releases, including whitespace. -/
def renderRecheckTrigger : String :=
  let failures := String.intercalate " AND " ((releaseRechecks.filter (·.passed)).map
    (fun r => "NEW.check_status != '" ++ r.wire ++ "'"))
  "CREATE TRIGGER release_recheck_auto_yank\nAFTER INSERT ON release_rechecks\n" ++
  "WHEN " ++ failures ++ "\nBEGIN\n  UPDATE release_ledgers\n" ++
  "     SET release_stage = '" ++ recheckTarget ++ "', post_release_smoke_status = '" ++ recheckTarget ++ "'\n" ++
  "   WHERE release_id = NEW.release_id AND release_stage = '" ++ recheckSource ++ "';\nEND;"

/-! #199. A withdrawal is not evidence of publication. The first timestamp is
    permanent. Keep the stage check as a conservative fallback for old inputs. -/
def receiptFrozenSpec {α β} (o : PeerOps α β) (stage : β) (stamped : α) : α :=
  o.either (o.eq stage recheckSource) stamped

def invalidFirstStamp {α β} (o : PeerOps α β) (stage : β) (has : α) : α :=
  o.both has (o.neg (o.eq stage recheckSource))

def invalidStampSpec {α β} (o : PeerOps α β) (stage : β) (had has changed : α) : α :=
  o.either (o.both had changed) (o.both (o.neg had) (invalidFirstStamp o stage has))

def mayRecordPublication (stage : String) (prev next : Option Int) : Bool :=
  !(invalidStampSpec (peerBool id) stage prev.isSome next.isSome (decide (prev ≠ next))) &&
    (stage != recheckSource || next.isSome)

theorem publication_timestamp_permanent (stage : String) (stamp : Int) (next : Option Int)
    (ok : mayRecordPublication stage (some stamp) next = true) :
    next = some stamp ∧ receiptFrozenSpec (peerBool id) stage next.isSome = true := by
  have eq : some stamp = next := by
    simpa [mayRecordPublication, invalidStampSpec, peerBool] using (Bool.and_eq_true_iff.mp ok).1
  subst next
  simp [receiptFrozenSpec, peerBool]

theorem first_publication_requires_stamp (stage : String) (next : Option Int)
    (ok : mayRecordPublication stage none next = true) :
    next.isSome = true ↔ stage = "published" := by
  cases next <;> simp [mayRecordPublication, invalidStampSpec, invalidFirstStamp, peerBool, recheckSource] at ok ⊢ <;> exact ok

theorem withdrawn_receipts_follow_history (stamp : Option Int) :
    receiptFrozenSpec (peerBool id) "yanked" stamp.isSome = stamp.isSome := by
  rfl

def renderReceiptGo : String :=
  peerGo "ReleaseReceiptsFrozen" "stage string, stamped bool"
    (receiptFrozenSpec (peerSyntax false) "stage" "stamped")

private def frozenSQL (p : String) :=
  receiptFrozenSpec (peerSyntax true) (p ++ ".release_stage") (p ++ ".published_at IS NOT NULL")

/-- SQLite REPLACE can remove a conflicting row without invoking its delete
    trigger. Check both the key and a possible explicit rowid before writing. -/
private def renderReceiptGuard (op suffix : String) : String :=
  let old := "EXISTS (SELECT 1 FROM release_ledgers l WHERE l.release_id = OLD.release_id AND " ++ frozenSQL "l" ++ ")"
  let dest := "EXISTS (SELECT 1 FROM release_ledgers l WHERE l.release_id = NEW.release_id AND " ++ frozenSQL "l" ++ ")" ++
    "\n  OR EXISTS (SELECT 1 FROM release_asset_receipts r JOIN release_ledgers l ON l.release_id = r.release_id" ++
    "\n              WHERE r.rowid = NEW.rowid AND " ++ frozenSQL "l" ++ ")"
  let guard := if op == "DELETE" then old else if op == "INSERT" then dest else old ++ "\n  OR " ++ dest
  let reason := if op == "DELETE" then "cannot be deleted" else "are immutable; record post-publish checks in release_rechecks"
  "CREATE TRIGGER release_receipt_after_publish" ++ suffix ++ "_guard\nBEFORE " ++ op ++ " ON release_asset_receipts\n" ++
  "WHEN " ++ guard ++ "\nBEGIN SELECT RAISE(ABORT, 'published release_asset_receipts " ++ reason ++ "'); END;"

/-- The three command tables start in the first state of the machine. SQLite
    REPLACE deletes on *any* unique conflict, even with recursive_triggers off. -/
def acceptsInsert (m : StateMachine) (status : String) (conflict : Bool) : Bool :=
  !conflict && m.states.head? == some status

theorem replacement_never_initializes (m : StateMachine) (s : String) :
    acceptsInsert m s true = false := by simp [acceptsInsert]

def renderInitial (m : StateMachine) (key extra : String) (invalid := "") : String :=
  "CREATE TRIGGER " ++ m.name ++ "_initial_guard\nBEFORE INSERT ON " ++ m.tableName ++
  "\nWHEN NEW.status != '" ++ m.states.head! ++ "' OR NEW." ++ key ++ " IS NULL\n" ++
  "  OR EXISTS (SELECT 1 FROM " ++ m.tableName ++ " x WHERE x.rowid = NEW.rowid OR x." ++ key ++
  " = NEW." ++ key ++ extra ++ ")" ++ invalid ++ "\nBEGIN SELECT RAISE(ABORT, '" ++ m.name ++ " initial state or replacement'); END;"

private def changed (cols : List String) : String :=
  String.intercalate "\n  OR " (cols.map fun c => "NEW." ++ c ++ " IS NOT OLD." ++ c)

def bindingGuards : List String := [
  renderInitial runsFSM "run_id"
    "\n    OR (x.requester_principal_id,x.session_id,x.idempotency_key) = (NEW.requester_principal_id,NEW.session_id,NEW.idempotency_key)",
  renderInitial approvalsFSM "approval_id"
    "\n    OR x.challenge_id = NEW.challenge_id"
    " OR NEW.consumed_by_effect_id IS NOT NULL\n  OR (NEW.run_id IS NOT NULL AND NEW.run_id IS NOT NEW.run_id_audit)",
  renderInitial externalEffectsFSM "effect_id" " OR x.effect_idempotency_key = NEW.effect_idempotency_key",
  "CREATE TRIGGER runs_identity_guard\nBEFORE UPDATE ON runs\nWHEN " ++
    changed ["rowid","run_id","requester_principal_id","session_id","idempotency_key"] ++
    "\nBEGIN SELECT RAISE(ABORT, 'immutable run identity'); END;",
  -- Only a real FK deletion may clear run_id. Reserved audit sentinels cannot detach.
  "CREATE TRIGGER approvals_binding_guard\nBEFORE UPDATE ON approvals\nWHEN " ++
    changed ["rowid","approval_id","project_id","run_id_audit","requested_by_principal","required_role",
      "action_scope","decision_mode","merge_policy_id","connector_id","tool_name","side_effect_class",
      "taint_source_summary","target_resource","canonical_args_hash","command_preview","summary_sha256",
      "risk_score_bps","idle_expires_at","hard_expires_at"] ++
    "\n  OR (OLD.run_id IS NOT NEW.run_id AND (NEW.run_id IS NOT NULL OR OLD.run_id_audit IN ('manual','delegated','')\n" ++
    "      OR EXISTS (SELECT 1 FROM runs WHERE run_id = OLD.run_id)))" ++
    "\n  OR (OLD.status != 'pending' AND (" ++ changed ["approved_via_device_id","challenge_id",
      "assurance_proof_sha256","auth_assurance","decided_by_principal","decided_at"] ++ "))\n" ++
    "  OR (NEW.consumed_by_effect_id IS NOT OLD.consumed_by_effect_id AND\n" ++
    "      (OLD.status != 'approved' OR OLD.consumed_by_effect_id IS NOT NULL))\n" ++
    "  OR EXISTS (SELECT 1 FROM approvals x WHERE x.rowid != OLD.rowid AND\n" ++
    "      (x.challenge_id = NEW.challenge_id OR x.consumed_by_effect_id = NEW.consumed_by_effect_id))\n" ++
    "BEGIN SELECT RAISE(ABORT, 'immutable approval binding or consumption'); END;",
  "CREATE TRIGGER external_effects_binding_guard\nBEFORE UPDATE ON external_effects\nWHEN " ++
    changed ["rowid","effect_id","effect_idempotency_key","project_id","run_id_audit","session_id_audit",
      "connector_id","target_kind","approval_id","canonical_req_sha256"] ++
    "\n  OR (OLD.target_kind != 'peer_dispatch' AND NEW.target_ref IS NOT OLD.target_ref)" ++
    "\n  OR (NEW.run_id IS NOT OLD.run_id AND NEW.run_id IS NOT NULL)\n" ++
    -- Failed dispatch may acquire a first diagnostic receipt, never replace it.
  "  OR (OLD.status IN ('confirmed','failed','canceled_before_dispatch') AND (" ++
    changed ["durable_payload_json","lease_owner","lease_expires_at"] ++ "))\n" ++
  "  OR (OLD.status IN ('confirmed','failed','canceled_before_dispatch') AND\n" ++
    "      (NEW.external_receipt_id IS NOT OLD.external_receipt_id AND (OLD.status != 'failed' OR OLD.external_receipt_id IS NOT NULL)))\n" ++
    "BEGIN SELECT RAISE(ABORT, 'immutable effect binding or receipt'); END;"
]

/-- The audit key survives ON DELETE SET NULL. Only a decision issued
    without a parent may have an unbound sentinel after detachment. -/
def runBindingSpec {α β} (o : PeerOps α β) (detached unbound liveMatch auditMatch : α) : α :=
  o.either (o.both detached unbound) (o.both liveMatch auditMatch)

theorem deleted_parent_cannot_transfer (same : Bool) :
    runBindingSpec (peerBool id) true false false same = false := by
  simp [runBindingSpec,peerBool]

private def runBindingSQL : String :=
  runBindingSpec (peerSyntax true) "a.run_id IS NULL" "a.run_id_audit IN ('manual','delegated','')"
    "a.run_id = NEW.run_id" "a.run_id_audit = NEW.run_id"

def claimSpec {α β} (o : PeerOps α β) (approved live unused : α) : α :=
  o.both approved (o.both live unused)

def freshApproval (approved consumed : Bool) (deadline now : Nat) : Bool :=
  claimSpec (peerBool id) approved (decide (now < deadline)) (!consumed)

theorem consumption_is_single_use (approved : Bool) (deadline now : Nat) :
    freshApproval approved true deadline now = false ∧ freshApproval true false now now = false ∧
    freshApproval true false (now+1) now = true := by
  simp [freshApproval, claimSpec, peerBool]

private def freshSQL : String :=
  claimSpec (peerSyntax true) "a.status = 'approved'" "a.hard_expires_at > unixepoch()" "a.consumed_by_effect_id IS NULL"

-- Select exactly one eligible decision. A failed claim aborts the outer statement.
def renderMergeClaim (update : Bool) : String :=
  let op := if update then "upd\nAFTER UPDATE" else "ins\nAFTER INSERT"
  let guard := if update then
    "  SELECT CASE WHEN OLD.status = 'merged' AND (" ++
    changed ["project_id","position","target_ref","pr_ref","head_sha"] ++
    ") THEN RAISE(ABORT, 'immutable merged binding') END;\n" else ""
  let claim := if update then "OLD.status != 'merged' AND " else ""
  "CREATE TRIGGER merge_queue_requires_approval_" ++ op ++ " ON merge_queue\nWHEN NEW.status = 'merged'\nBEGIN\n" ++ guard ++
  "  UPDATE approvals SET consumed_by_effect_id = 'merge:' || approval_id\n" ++
  "   WHERE " ++ claim ++ "approval_id = (SELECT a.approval_id FROM approvals a WHERE " ++ freshSQL ++
  "\n     AND a.project_id = NEW.project_id AND a.action_scope = 'scm_merge' AND a.target_resource = NEW.pr_ref\n" ++
  "     AND a.canonical_args_hash = (NEW.target_ref || '@' || NEW.head_sha) ORDER BY a.hard_expires_at,a.approval_id LIMIT 1);\n" ++
  "  SELECT CASE WHEN " ++ claim ++ "changes() != 1 THEN RAISE(ABORT, 'merge_queue requires unused scm_merge approval') END;\nEND;"

def releaseClaim : String :=
  "CREATE TRIGGER release_claim_approval\nAFTER INSERT ON release_ledgers\nBEGIN\n" ++
  "  UPDATE approvals SET consumed_by_effect_id = 'release:' || NEW.release_id WHERE approval_id = NEW.approval_id AND consumed_by_effect_id IS NULL;\n" ++
  "  SELECT CASE WHEN changes() != 1 THEN RAISE(ABORT, 'release approval already consumed') END;\nEND;"

private def renderLedgerGuard (update : Bool) : String :=
  let op := if update then "upd\nBEFORE UPDATE" else "ins\nBEFORE INSERT"
  let stamp := if update then
    invalidStampSpec (peerSyntax true) "NEW.release_stage" "OLD.published_at IS NOT NULL"
      "NEW.published_at IS NOT NULL" "NEW.published_at IS NOT OLD.published_at"
    else invalidFirstStamp (peerSyntax true) "NEW.release_stage" "NEW.published_at IS NOT NULL"
  let identity := if update then
    "    WHEN " ++ frozenSQL "OLD" ++ " AND (NEW.release_id IS NOT OLD.release_id\n" ++
    "      OR NEW.project_id IS NOT OLD.project_id OR NEW.semver_tag IS NOT OLD.semver_tag)\n" ++
    "    THEN RAISE(ABORT, 'published release identity is immutable')\n" else ""
  "CREATE TRIGGER release_ledger_guard_" ++ op ++ " ON release_ledgers\nBEGIN\n  SELECT CASE\n" ++
  "    WHEN " ++ stamp ++ "\n    THEN RAISE(ABORT, 'published_at must record the first publication')\n" ++ identity ++
  "    WHEN EXISTS (SELECT 1 FROM release_ledgers l WHERE " ++ frozenSQL "l" ++
    (if update then " AND l.rowid != OLD.rowid" else "") ++ "\n" ++
  "      AND (l.rowid = NEW.rowid OR l.release_id = NEW.release_id\n" ++
  "        OR (l.project_id = NEW.project_id AND l.semver_tag = NEW.semver_tag)))\n" ++
  "    THEN RAISE(ABORT, 'published release cannot be replaced')\n" ++
  "    WHEN NOT EXISTS (\n      SELECT 1 FROM approvals a\n" ++
  "       WHERE a.approval_id = NEW.approval_id AND a.project_id = NEW.project_id\n" ++
  "         AND a.action_scope = 'scm_release' AND " ++
    (if update then "a.status = 'approved' AND a.consumed_by_effect_id = 'release:' || OLD.release_id\n" ++
      "         AND NEW.release_id IS OLD.release_id AND NEW.approval_id IS OLD.approval_id AND NEW.project_id IS OLD.project_id\n" ++
      "         AND NEW.semver_tag IS OLD.semver_tag AND NEW.tag_target_commit_sha IS OLD.tag_target_commit_sha\n" ++
      "         AND NEW.merge_commit_sha IS OLD.merge_commit_sha AND NEW.pr_verified_commit_sha IS OLD.pr_verified_commit_sha\n" ++
      "         AND (NEW.release_stage IN ('yanked',OLD.release_stage) OR a.hard_expires_at > unixepoch())"
    else freshSQL) ++ "\n" ++
  "         AND a.target_resource = 'tag:' || NEW.semver_tag\n    )\n" ++
  "    THEN RAISE(ABORT, 'release_ledgers requires an approved scm_release approval for the same project and semver_tag')\n" ++
  "    WHEN NEW.release_stage = '" ++ recheckSource ++ "'\n" ++
  "      AND (SELECT COUNT(*) FROM release_asset_receipts WHERE release_id = NEW.release_id AND upload_status = 'smoke_verified') < 5\n" ++
  "    THEN RAISE(ABORT, 'cannot mark release published until all 5 Tier-1 target assets are smoke_verified')\n  END;\nEND;"

def renderPublicationTriggers : String :=
  String.intercalate "\n\n" [
    renderLedgerGuard false, renderLedgerGuard true,
    "CREATE TRIGGER release_ledger_after_publish_del_guard\nBEFORE DELETE ON release_ledgers\nWHEN " ++
      frozenSQL "OLD" ++ "\nBEGIN SELECT RAISE(ABORT, 'published release cannot be deleted'); END;",
    renderReceiptGuard "INSERT" "_ins", renderReceiptGuard "UPDATE" "", renderReceiptGuard "DELETE" "_del"]

def renderPeerGo : String :=
  let o := peerSyntax false
  "const PeerCloudZone = \"" ++ peerCloud ++ "\"\n\n" ++
  peerGo "IsValidPeerConnectorSpec" "transport, zone, auth, owner string"
    (isValidPeerConnectorSpec o "transport" "zone" "auth" "owner") ++ "\n" ++
  peerGo "CanPreparePeerDispatchEgress" "enabled bool, transport, zone, inference, channel, runID, requester, owner string"
    (canPreparePeerDispatchEgress o "enabled" "transport" "zone" "inference" "channel" "runID" "requester" "owner") ++ "\n" ++
  peerGo "CanUpdatePeerDispatchEgress" "prev, next string, unchanged, eligible bool"
    (canUpdatePeerDispatchEgress o "prev" "next" "unchanged" "eligible")

def peerBinding := ["project_id", "target_kind", "target_ref", "connector_id", "run_id",
                    "run_id_audit", "canonical_req_sha256"]

def renderPeerTrigger (update : Bool) : String :=
  let o := peerSyntax true
  let valid := isValidPeerConnectorSpec o "c.transport" "c.trust_zone" "c.auth_kind" "c.owner_principal_id"
  let allow := canPreparePeerDispatchEgress o "c.enabled = 1" "c.transport" "c.trust_zone"
    "p.inference_egress" "p.channel_connector_egress" "NEW.run_id" "r.requester_principal_id" "c.owner_principal_id"
  let eligible := "EXISTS (\n    SELECT 1 FROM peer_connectors c JOIN projects p ON p.id = NEW.project_id\n" ++
    "    LEFT JOIN runs r ON r.run_id = NEW.run_id\n    WHERE c.connector_id = NEW.connector_id\n" ++
    "      AND " ++ valid ++ "\n      AND " ++ allow ++ "\n  )"
  let unchanged := "(" ++ String.intercalate "\n    AND " (peerBinding.map fun f => "NEW." ++ f ++ " IS OLD." ++ f) ++ ")"
  let condition := if update then canUpdatePeerDispatchEgress o "OLD.status" "NEW.status" unchanged eligible else eligible
  "CREATE TRIGGER peer_dispatch_egress_guard_" ++ (if update then "upd" else "ins") ++ "\nBEFORE " ++
    (if update then "UPDATE OF status, " ++ String.intercalate ", " peerBinding else "INSERT") ++ " ON external_effects\n" ++
    (if update then "WHEN (OLD.target_kind = 'peer_dispatch' OR NEW.target_kind = 'peer_dispatch')" else "WHEN NEW.target_kind = 'peer_dispatch'") ++
    "\n  AND NOT " ++ condition ++ "\nBEGIN\n  SELECT RAISE(ABORT, 'peer_dispatch connector, egress or binding rejected');\nEND;"

/-! #167. One set of approval authorization rules (role hierarchy, interactive biometric/visual-diff,
    and delegated policy), interpreted as Boolean decisions, Go, and SQLite triggers. -/

def approvalHighRiskBiometricBps : Nat := 7500
def approvalMinProofLen          : Nat := 16

def approvalProtectedScopes     : List String := ["scm_merge", "scm_release", "trust_core_override"]
def approvalBiometricAssurances : List String := ["hardware_biometric", "hardware_biometric_visual_diff"]
def approvalDelegatedScopes     : List String := ["scm_issue", "scm_pr", "scm_merge", "scm_release"]

def isApprovalProtectedScope {α β} (o : PeerOps α β) (actionScope : β) : α :=
  approvalProtectedScopes.tail.foldl (fun acc s => o.either acc (o.eq actionScope s))
    (o.eq actionScope approvalProtectedScopes.head!)

def canDecideApprovalRoleSpec {α β} (o : PeerOps α β)
    (principalKind memberRole requiredRole actionScope : β) : α :=
  let isHuman := o.eq principalKind "human"
  let needsOwner := o.either (o.eq requiredRole "owner") (isApprovalProtectedScope o actionScope)
  let ownerOk := o.eq memberRole "owner"
  let adminOk := o.either ownerOk (o.eq memberRole "admin")
  let memberOk := o.either adminOk (o.eq memberRole "member")
  let roleOk := o.either
    (o.both needsOwner ownerOk)
    (o.both (o.neg needsOwner)
      (o.either (o.both (o.eq requiredRole "admin") adminOk)
                (o.both (o.eq requiredRole "member") memberOk)))
  o.both isHuman roleOk

def canAuthorizeApprovalInteractiveSpec {α β} (o : PeerOps α β)
    (status decisionMode actionScope authAssurance : β)
    (highRisk deviceOwned bioCap visCap proofLenOk challengeValid : α) : α :=
  let approved := o.eq status "approved"
  let interactive := o.eq decisionMode "interactive"
  let protectedScope := isApprovalProtectedScope o actionScope
  let needsBio := o.both approved (o.both interactive (o.either highRisk protectedScope))
  let bioAssurance := approvalBiometricAssurances.tail.foldl
    (fun acc a => o.either acc (o.eq authAssurance a))
    (o.eq authAssurance approvalBiometricAssurances.head!)
  let bioSatisfied := o.both bioAssurance (o.both bioCap (o.both proofLenOk challengeValid))
  let needsVisual := o.both approved (o.eq actionScope "trust_core_override")
  let visualSatisfied := o.both (o.eq authAssurance "hardware_biometric_visual_diff") visCap
  o.both deviceOwned
    (o.both (o.either (o.neg needsBio) bioSatisfied)
            (o.either (o.neg needsVisual) visualSatisfied))

def canAuthorizeApprovalDelegatedSpec {α β} (o : PeerOps α β)
    (decisionMode actionScope authAssurance allowedActions runTaint : β)
    (policyActive hasRun : α) : α :=
  let delegated := o.eq decisionMode "delegated_policy"
  let validScope := approvalDelegatedScopes.tail.foldl
    (fun acc s => o.either acc (o.eq actionScope s))
    (o.eq actionScope approvalDelegatedScopes.head!)
  let isRelease := o.eq actionScope "scm_release"
  let releaseOk := o.both (o.eq allowedActions "merge_and_release")
    (o.both hasRun (o.neg (o.eq runTaint "external")))
  let delegatedOk := o.both (o.eq authAssurance "delegated_policy")
    (o.both validScope (o.both policyActive (o.either (o.neg isRelease) releaseOk)))
  o.either (o.neg delegated) delegatedOk

def renderApprovalGo : String :=
  let o := peerSyntax false
  let roleExpr := canDecideApprovalRoleSpec o "principalKind" "memberRole" "requiredRole" "actionScope"
  let interEnsures := canAuthorizeApprovalInteractiveSpec o "status" "decisionMode" "actionScope" "authAssurance"
    ("(riskBps >= " ++ toString approvalHighRiskBiometricBps ++ ")")
    "deviceOwned" "bioCap" "visCap"
    ("(proofLen >= " ++ toString approvalMinProofLen ++ ")")
    "challengeValid"
  let interBody := canAuthorizeApprovalInteractiveSpec o "status" "decisionMode" "actionScope" "authAssurance"
    "(riskBps >= HighRiskBiometricBps)"
    "deviceOwned" "bioCap" "visCap"
    "(proofLen >= MinAssuranceProofLen)"
    "challengeValid"
  let delExpr := canAuthorizeApprovalDelegatedSpec o "decisionMode" "actionScope" "authAssurance" "allowedActions" "runTaint"
    "policyActive" "hasRun"
  peerGo "CanDecideApprovalRole" "principalKind, memberRole, requiredRole, actionScope string" roleExpr ++ "\n" ++
  "//lean:ensures result == " ++ interEnsures ++ "\n" ++
  "func CanAuthorizeApprovalInteractive(status, decisionMode, actionScope, authAssurance string, riskBps int, deviceOwned, bioCap, visCap bool, proofLen int, challengeValid bool) bool {\n" ++
  "\tif " ++ interBody ++ " {\n\t\treturn true\n\t}\n\treturn false\n}\n\n" ++
  peerGo "CanAuthorizeApprovalDelegated" "decisionMode, actionScope, authAssurance, allowedActions, runTaint string, policyActive, hasRun bool" delExpr

def renderApprovalRoleGuardTrigger (update : Bool) : String :=
  let o := peerSyntax true
  let principalKindSQL := "COALESCE((SELECT principal_kind FROM principals WHERE principal_id = NEW.decided_by_principal), '')"
  let memberRoleSQL := "COALESCE((SELECT role FROM project_members WHERE project_id = NEW.project_id AND principal_id = NEW.decided_by_principal), '')"
  let requiredRoleSQL := "COALESCE(NEW.required_role, '')"
  let actionScopeSQL := "COALESCE(NEW.action_scope, '')"
  let roleOk := canDecideApprovalRoleSpec o principalKindSQL memberRoleSQL requiredRoleSQL actionScopeSQL
  let statusSQL := "COALESCE(NEW.status, '')"
  let modeSQL := "COALESCE(NEW.decision_mode, '')"
  let assuranceSQL := "COALESCE(NEW.auth_assurance, '')"
  let highRiskSQL := "(COALESCE(NEW.risk_score_bps, 0) >= " ++ toString approvalHighRiskBiometricBps ++ ")"
  let deviceOwnedSQL := "(NEW.approved_via_device_id IS NULL OR EXISTS (SELECT 1 FROM paired_devices pd WHERE pd.device_id = NEW.approved_via_device_id AND pd.principal_id = NEW.decided_by_principal AND pd.status = 'active'))"
  let bioCapSQL := "(NEW.approved_via_device_id IS NOT NULL AND COALESCE((SELECT biometric_capable FROM paired_devices WHERE device_id = NEW.approved_via_device_id), 0) = 1)"
  let visCapSQL := "(NEW.approved_via_device_id IS NOT NULL AND COALESCE((SELECT visual_diff_capable FROM paired_devices WHERE device_id = NEW.approved_via_device_id), 0) = 1)"
  let proofLenOkSQL := "(COALESCE(length(NEW.assurance_proof_sha256), 0) >= " ++ toString approvalMinProofLen ++ ")"
  let consumedCond := if update then "(ac.consumed_by_approval_id IS NULL OR ac.consumed_by_approval_id = NEW.approval_id)" else "ac.consumed_by_approval_id IS NULL"
  let challengeValidSQL := "(NEW.challenge_id IS NOT NULL AND EXISTS (SELECT 1 FROM approval_challenges ac WHERE ac.challenge_id = NEW.challenge_id AND ac.target_approval_id = NEW.approval_id AND ac.project_id = NEW.project_id AND ac.device_id = NEW.approved_via_device_id AND ac.action_scope = NEW.action_scope AND ac.target_resource = NEW.target_resource AND ac.canonical_args_hash = NEW.canonical_args_hash AND ac.summary_sha256 = NEW.summary_sha256 AND " ++ consumedCond ++ " AND NEW.decided_at IS NOT NULL AND NEW.decided_at <= ac.expires_at))"
  let interOk := canAuthorizeApprovalInteractiveSpec o statusSQL modeSQL actionScopeSQL assuranceSQL
    highRiskSQL deviceOwnedSQL bioCapSQL visCapSQL proofLenOkSQL challengeValidSQL
  let allowedActionsSQL := "COALESCE((SELECT allowed_actions FROM merge_policies WHERE policy_id = NEW.merge_policy_id), '')"
  let runTaintSQL := "COALESCE((SELECT taint_class FROM runs WHERE run_id = NEW.run_id), '')"
  let policyActiveSQL := "(NEW.merge_policy_id IS NOT NULL AND EXISTS (SELECT 1 FROM merge_policies mp WHERE mp.policy_id = NEW.merge_policy_id AND mp.project_id = NEW.project_id AND mp.approved_by_principal = NEW.decided_by_principal AND mp.revoked = 0 AND COALESCE(NEW.decided_at, 0) <= mp.expires_at))"
  let hasRunSQL := "(NEW.run_id IS NOT NULL)"
  let delOk := canAuthorizeApprovalDelegatedSpec o modeSQL actionScopeSQL assuranceSQL allowedActionsSQL runTaintSQL
    policyActiveSQL hasRunSQL
  "CREATE TRIGGER approvals_human_role_guard_" ++ (if update then "upd" else "ins") ++ "\n" ++
  "BEFORE " ++ (if update then "UPDATE" else "INSERT") ++ " ON approvals\n" ++
  "WHEN NEW.status = 'approved' OR NEW.decided_by_principal IS NOT NULL\n" ++
  "BEGIN\n" ++
  "  SELECT CASE\n" ++
  "    WHEN NEW.decided_by_principal IS NULL OR NOT " ++ roleOk ++ "\n" ++
  "    THEN RAISE(ABORT, 'only an authorized human principal with required project role can decide approvals')\n" ++
  "    WHEN NOT " ++ interOk ++ "\n" ++
  "    THEN RAISE(ABORT, 'interactive approval violates active device ownership, high-risk biometric challenge, proof length, or visual_diff_capable requirement')\n" ++
  "    WHEN NOT " ++ delOk ++ "\n" ++
  "    THEN RAISE(ABORT, 'delegated_policy approval violates scope, approver, expiry, merge_and_release, or external-taint restriction')\n" ++
  "  END;\n" ++
  "  UPDATE approval_challenges SET consumed_by_approval_id = NEW.approval_id\n" ++
  "   WHERE NEW.status = 'approved' AND NEW.challenge_id IS NOT NULL AND challenge_id = NEW.challenge_id AND consumed_by_approval_id IS NULL;\n" ++
  "END;"

/-! ## 2C. Paired Devices, Owner Playbooks & Merge Policy Governance SSOT (#171) -/

def playbookBiometricThresholdBps  : Nat := 2500
def playbookDefaultRiskBps         : Nat := 7499
def playbookMaxRiskBps             : Nat := 8999
def mergePolicyDefaultMaxDiffLines : Nat := 300
def mergePolicyMaxTTLSec           : Nat := 2592000

def canPairDeviceSpec {α β} (o : PeerOps α β)
    (principalKind deviceKind : β) (visualDiffCapable : α) : α :=
  o.both (o.eq principalKind "human")
    (o.neg (o.both (o.eq deviceKind "biometric_wearable") visualDiffCapable))

def canConfigureOwnerPlaybookSpec {α β} (o : PeerOps α β)
    (principalKind memberRole : β) (requireBiometric riskNonNeg riskWithinMax riskBelowBioCliff : α) : α :=
  o.both (o.eq principalKind "human")
    (o.both (o.eq memberRole "owner")
      (o.both riskNonNeg
        (o.both riskWithinMax (o.either requireBiometric riskBelowBioCliff))))

def canConfigureMergePolicySpec {α β} (o : PeerOps α β)
    (principalKind memberRole : β) (touchesTrustCore diffPos ttlValid : α) : α :=
  o.both (o.eq principalKind "human")
    (o.both (o.eq memberRole "owner")
      (o.both (o.neg touchesTrustCore) (o.both diffPos ttlValid)))

def renderGovernanceGo : String :=
  let o := peerSyntax false
  let pairExpr := canPairDeviceSpec o "actorKind" "deviceKind" "visualDiffCapable"
  let pbEnsures := canConfigureOwnerPlaybookSpec o "actorKind" "memberRole" "requireBiometric"
    "(maxRiskScoreBps >= 0)"
    ("(maxRiskScoreBps <= " ++ toString playbookMaxRiskBps ++ ")")
    ("(maxRiskScoreBps < " ++ toString playbookBiometricThresholdBps ++ ")")
  let pbBody := canConfigureOwnerPlaybookSpec o "actorKind" "memberRole" "requireBiometric"
    "(maxRiskScoreBps >= 0)"
    "(maxRiskScoreBps <= PlaybookMaxRiskBps)"
    "(maxRiskScoreBps < AutoAllowMaxBps)"
  let mpEnsures := canConfigureMergePolicySpec o "actorKind" "memberRole" "touchesTrustCore"
    "(maxDiffLines > 0)"
    ("(createdAt >= 0 && expiresAt > createdAt && expiresAt-createdAt <= " ++ toString mergePolicyMaxTTLSec ++ ")")
  let mpBody := canConfigureMergePolicySpec o "actorKind" "memberRole" "touchesTrustCore"
    "(maxDiffLines > 0)"
    "(createdAt >= 0 && expiresAt > createdAt && expiresAt-createdAt <= MergePolicyMaxTTLSec)"
  peerGo "CanPairDevice" "actorKind, deviceKind string, visualDiffCapable bool" pairExpr ++ "\n" ++
  "//lean:ensures result == " ++ pbEnsures ++ "\n" ++
  "func CanConfigureOwnerPlaybook(actorKind, memberRole string, requireBiometric bool, maxRiskScoreBps int) bool {\n" ++
  "\tif " ++ pbBody ++ " {\n\t\treturn true\n\t}\n\treturn false\n}\n\n" ++
  "//lean:ensures result == " ++ mpEnsures ++ "\n" ++
  "func CanConfigureMergePolicy(actorKind, memberRole string, touchesTrustCore bool, maxDiffLines int, createdAt, expiresAt int64) bool {\n" ++
  "\tif " ++ mpBody ++ " {\n\t\treturn true\n\t}\n\treturn false\n}\n"

def renderPairedDeviceGuardTrigger (update : Bool) : String :=
  let o := peerSyntax true
  let pkSQL := "COALESCE((SELECT principal_kind FROM principals WHERE principal_id = NEW.principal_id), '')"
  let dkSQL := "COALESCE(NEW.device_kind, '')"
  let visSQL := "(COALESCE(NEW.visual_diff_capable, 0) = 1)"
  let ok := canPairDeviceSpec o pkSQL dkSQL visSQL
  "CREATE TRIGGER paired_device_guard_" ++ (if update then "upd" else "ins") ++ "\n" ++
  "BEFORE " ++ (if update then "UPDATE" else "INSERT") ++ " ON paired_devices\n" ++
  "WHEN NOT " ++ ok ++ "\n" ++
  "BEGIN\n" ++
  "  SELECT RAISE(ABORT, 'paired_devices must belong to human and biometric_wearable cannot claim visual_diff_capable=1');\n" ++
  "END;"

def renderOwnerPlaybookGuardTrigger (update : Bool) : String :=
  let o := peerSyntax true
  let pkSQL := "COALESCE((SELECT principal_kind FROM principals WHERE principal_id = NEW.owner_principal_id), '')"
  let roleSQL := "COALESCE((SELECT role FROM project_members WHERE project_id = NEW.project_id AND principal_id = NEW.owner_principal_id), '')"
  let bioSQL := "(COALESCE(NEW.require_biometric, 0) = 1)"
  let nonNegSQL := "(COALESCE(NEW.max_risk_score_bps, -1) >= 0)"
  let maxSQL := "(COALESCE(NEW.max_risk_score_bps, " ++ toString (playbookMaxRiskBps + 1) ++ ") <= " ++ toString playbookMaxRiskBps ++ ")"
  let belowBioSQL := "(COALESCE(NEW.max_risk_score_bps, " ++ toString (playbookMaxRiskBps + 1) ++ ") < " ++ toString playbookBiometricThresholdBps ++ ")"
  let ok := canConfigureOwnerPlaybookSpec o pkSQL roleSQL bioSQL nonNegSQL maxSQL belowBioSQL
  "CREATE TRIGGER owner_playbook_guard_" ++ (if update then "upd" else "ins") ++ "\n" ++
  "BEFORE " ++ (if update then "UPDATE" else "INSERT") ++ " ON owner_playbooks\n" ++
  "WHEN NOT " ++ ok ++ "\n" ++
  "BEGIN\n" ++
  "  SELECT RAISE(ABORT, 'owner_playbooks requires an active human owner and require_biometric=1 for >=2500 bps');\n" ++
  "END;"

def renderMergePolicyOwnerTrigger (update : Bool) : String :=
  let o := peerSyntax true
  let pkSQL := "COALESCE((SELECT principal_kind FROM principals WHERE principal_id = NEW.approved_by_principal), '')"
  let roleSQL := "COALESCE((SELECT role FROM project_members WHERE project_id = NEW.project_id AND principal_id = NEW.approved_by_principal), '')"
  let trustSQL := "(COALESCE(NEW.touches_trust_core, 1) != 0)"
  let diffSQL := "(COALESCE(NEW.max_diff_lines, 0) > 0)"
  let ttlSQL := "(COALESCE(NEW.created_at, -1) >= 0 AND NEW.expires_at > NEW.created_at AND (NEW.expires_at - NEW.created_at) <= " ++ toString mergePolicyMaxTTLSec ++ ")"
  let ok := canConfigureMergePolicySpec o pkSQL roleSQL trustSQL diffSQL ttlSQL
  let guardCond := if update then "NEW.revoked = 0 AND NOT " ++ ok else "NOT " ++ ok
  let msg := if update then "active merge_policy requires an active human project owner" else "merge_policy must be approved by an active human project owner"
  "CREATE TRIGGER merge_policy_owner_only_" ++ (if update then "upd" else "ins") ++ "\n" ++
  "BEFORE " ++ (if update then "UPDATE" else "INSERT") ++ " ON merge_policies\n" ++
  "WHEN " ++ guardCond ++ "\n" ++
  "BEGIN\n" ++
  "  SELECT RAISE(ABORT, '" ++ msg ++ "');\n" ++
  "END;"

def renderOwnerChangeRevokesMergePoliciesTrigger : String :=
  "CREATE TRIGGER owner_change_revokes_merge_policies\n" ++
  "AFTER UPDATE OF role ON project_members\n" ++
  "WHEN OLD.role = 'owner' AND NEW.role IS NOT 'owner'\n" ++
  "BEGIN\n" ++
  "  UPDATE merge_policies SET revoked = 1\n" ++
  "   WHERE project_id = NEW.project_id AND approved_by_principal = NEW.principal_id;\n" ++
  "END;"

/-! ## 2D. Space Membership, 2-Axis Egress, Consent Revocation & External Effect Approval Consumption SSOT (#174) -/

def activeSpaceMemberRoles : List String := ["owner", "admin", "member", "reviewer", "viewer"]

def canAllowExternalSpaceEgressSpec {α β} (o : PeerOps α β) (inferenceEgress channelEgress : β) : α :=
  o.both (o.eq inferenceEgress "cloud_allowed") (o.neg (o.eq channelEgress "none"))

def canJoinSpaceMemberSpec {α β} (o : PeerOps α β)
    (memberActive : α) (trustZone transport inferenceEgress channelEgress editorMode : β) : α :=
  let isCloud := o.eq trustZone peerCloud
  let egressOk := o.either (o.neg isCloud) (canAllowExternalSpaceEgressSpec o inferenceEgress channelEgress)
  let isWorktree := o.eq editorMode "workspace_worktree"
  let worktreeOk := o.both
    (o.neg (o.both isCloud isWorktree))
    (o.neg (o.both (o.eq transport "official_harness_acp") isWorktree))
  o.both memberActive (o.both egressOk worktreeOk)

/-! ## Chain lead editors (#179)

The session lookup returns no role for a missing membership. An absent editor
is allowed. An editor with no bound connector has no family constraint. On
UPDATE an assignment, replacement or removal requires a strictly larger
epoch. The same editor, including NULL → NULL, permits an unchanged epoch.
Compare the two integers directly, without incrementing a possibly maximal epoch. -/

structure EditorChecks (α : Type) where
  wrongRole : α
  wrongFamily : α
  decreased : α
  stale : α

/-- Four rejection conditions shared by the SQLite, Go and value interpreters. -/
def editorChecks {α β ν} (both : α → α → α) (wire : String → β)
    (different : β → β → α) (lt le : ν → ν → α)
    (assigned bound changed : α) (role model family : β) (prev next : ν) : EditorChecks α :=
  { wrongRole := both assigned (different role (wire "lead_editor"))
    wrongFamily := both assigned (both bound (different family model))
    decreased := lt next prev
    stale := both changed (le next prev) }

def editorAllowed {α β} (o : PeerOps α β) (update : α) (bad : EditorChecks α) : α :=
  o.neg (o.either (o.either bad.wrongRole bad.wrongFamily)
    (o.both update (o.either bad.decreased bad.stale)))

/-- A NULL and an empty ID are distinct. Contents of an absent ID are ignored. -/
def editorChanged {β} [DecidableEq β] (had assigned : Bool) (oldId newId : β) : Bool :=
  decide (had ≠ assigned) || (assigned && decide (oldId ≠ newId))

def canSetChainEditorSpec {β ν} [DecidableEq β] [LT ν] [LE ν]
    [DecidableLT ν] [DecidableLE ν] (wire : String → β)
    (update had assigned bound : Bool) (oldId newId role model family : β) (prev next : ν) : Bool :=
  editorAllowed (peerBool wire) update (editorChecks (· && ·) wire
    (fun a b => decide (a ≠ b)) (fun a b => decide (a < b)) (fun a b => decide (a ≤ b))
    assigned bound (editorChanged had assigned oldId newId) role model family prev next)

theorem editor_changed_iff (had assigned : Bool) (a b : String) :
    editorChanged had assigned a b = true ↔
      (if had then some a else none) ≠ (if assigned then some b else none) := by
  cases had <;> cases assigned <;> simp [editorChanged]

theorem editor_epoch_increases (had assigned bound : Bool) (a b role model family : String)
    (prev next : Nat) (changed : editorChanged had assigned a b = true)
    (ok : canSetChainEditorSpec id true had assigned bound a b role model family prev next = true) :
    prev < next := by
  apply Nat.lt_of_not_ge
  intro le
  simp [canSetChainEditorSpec, editorAllowed, peerBool, editorChecks, changed, le] at ok

theorem editor_epoch_nondecreasing (had assigned bound : Bool) (a b role model family : String)
    (prev next : Nat)
    (ok : canSetChainEditorSpec id true had assigned bound a b role model family prev next = true) :
    prev ≤ next := by
  apply Nat.le_of_not_gt
  intro lt
  simp [canSetChainEditorSpec, editorAllowed, peerBool, editorChecks, lt] at ok

def renderEditorGo : String :=
  let o := peerSyntax false
  let bad := editorChecks o.both (fun s => "\"" ++ s ++ "\"")
    (fun a b => "(" ++ a ++ " != " ++ b ++ ")")
    (fun a b => "(" ++ a ++ " < " ++ b ++ ")")
    (fun a b => "(" ++ a ++ " <= " ++ b ++ ")")
    "assigned" "bound" "((had != assigned) || (assigned && (oldID != newID)))"
    "role" "model" "family" "prev" "next"
  peerGo "CanSetChainEditor"
    "update, had, assigned, bound bool, oldID, newID, role, model, family string, prev, next int64"
    (editorAllowed o "update" bad)

/-- Preserve the previous sqlite_master definitions byte-for-byte on existing DBs. -/
def renderEditorTrigger (update : Bool) : String :=
  let lead := "NEW.lead_editor_principal_id"
  let role := "(SELECT collab_role FROM space_members WHERE session_id = NEW.session_id AND principal_id = " ++ lead ++ ")"
  let model := "(SELECT pc.model_family FROM principals p JOIN peer_connectors pc ON pc.connector_id = p.connector_id WHERE p.principal_id = " ++ lead ++ ")"
  let bad := editorChecks (fun a b => a ++ "\n      AND " ++ b) (fun s => "'" ++ s ++ "'")
    (fun a b => a ++ " IS NOT " ++ b) (fun a b => a ++ " < " ++ b) (fun a b => a ++ " <= " ++ b)
    (lead ++ " IS NOT NULL") (model ++ " IS NOT NULL") (lead ++ " IS NOT OLD.lead_editor_principal_id")
    role model "NEW.lead_model_family" "OLD.editor_epoch" "NEW.editor_epoch"
  let header := "CREATE TRIGGER chain_lead_editor_guard_"
  if update then
    header ++ "upd\nBEFORE UPDATE OF lead_editor_principal_id, lead_model_family, editor_epoch ON collab_chains\n" ++
    "BEGIN\n  SELECT CASE\n    WHEN " ++ bad.decreased ++ "\n" ++
    "    THEN RAISE(ABORT, 'collab_chains.editor_epoch must not decrease')\n" ++
    "    WHEN " ++ bad.wrongRole ++ "\n" ++
    "    THEN RAISE(ABORT, 'lead_editor_principal_id must hold collab_role=lead_editor in space_members')\n" ++
    "    WHEN " ++ bad.wrongFamily ++ "\n" ++
    "    THEN RAISE(ABORT, 'lead_model_family must match bound peer_connector model_family')\n" ++
    "    WHEN " ++ bad.stale ++ "\n" ++
    "    THEN RAISE(ABORT, 'changing lead_editor_principal_id requires incrementing editor_epoch')\n  END;\nEND;"
  else
    header ++ "ins\nBEFORE INSERT ON collab_chains\nWHEN (" ++ bad.wrongRole ++ ")\n  OR (" ++ bad.wrongFamily ++ ")\n" ++
    "BEGIN SELECT RAISE(ABORT, 'lead_editor_principal_id must be space lead_editor and lead_model_family must match connector'); END;"

/-! ## Collaboration round snapshots (#183)

The four insertion checks and unconditional update rejection share one expression.
SQLite's IS NOT treats a missing chain editor as unequal to any NOT NULL round
editor. The value and Go interpreters carry presence bits, including for "". -/

def roundRejected {α β} (both either : α → α → α) (group : α → α)
    (different : β → β → α) (update wrongLead bound unbound recorded : α)
    (family chainFamily model prior : β) : α :=
  either update (either wrongLead (either (different family chainFamily)
    (either (group (both bound (different family model)))
      (group (both unbound (both recorded (different family prior)))))))

def canWriteRoundSpec {β} [DecidableEq β] (update assigned bound recorded : Bool)
    (lead chainLead family chainFamily model prior : β) : Bool :=
  !roundRejected (· && ·) (· || ·) id (fun a b => decide (a ≠ b))
    update (!assigned || decide (lead ≠ chainLead)) bound (!bound) recorded
    family chainFamily model prior

theorem round_insert_iff (assigned bound recorded : Bool)
    (lead chainLead family chainFamily model prior : String) :
    canWriteRoundSpec false assigned bound recorded lead chainLead family chainFamily model prior = true ↔
      assigned = true ∧ lead = chainLead ∧ family = chainFamily ∧
        (if bound then family = model else if recorded then family = prior else True) := by
  cases bound <;> cases recorded <;> simp [canWriteRoundSpec, roundRejected, and_assoc]

theorem round_connector_priority (recorded : Bool) (lead family model prior : String) :
    canWriteRoundSpec false true true recorded lead lead family family model prior = true ↔
      family = model := by
  simp [round_insert_iff]

theorem round_recorded_fallback (lead family model prior : String) :
    canWriteRoundSpec false true false true lead lead family family model prior = true ↔
      family = prior := by
  simp [round_insert_iff]

theorem round_without_binding (lead family model prior : String) :
    canWriteRoundSpec false true false false lead lead family family model prior = true := by
  simp [round_insert_iff]

theorem round_immutable (assigned bound recorded : Bool)
    (lead chainLead family chainFamily model prior : String) :
    canWriteRoundSpec true assigned bound recorded lead chainLead family chainFamily model prior = false := by
  simp [canWriteRoundSpec, roundRejected]

def renderRoundGo : String :=
  let o := peerSyntax false
  let bad := roundRejected o.both o.either id (fun a b => "(" ++ a ++ " != " ++ b ++ ")")
    "update" "(!assigned || (lead != chainLead))" "bound" "!bound" "recorded"
    "family" "chainFamily" "model" "prior"
  peerGo "CanWriteCollabRound"
    "update, assigned, bound, recorded bool, lead, chainLead, family, chainFamily, model, prior string"
    (o.neg bad)

/-- #212. Facts are read under the same write transaction as the verdict.
    The table CHECK enforces the final clause, including on UPDATE. -/
def verdictAllowed {α β} (o : PeerOps α β)
    (reviewer selfReview familyMatch approve p0 p1 : α) : α :=
  o.both (o.both reviewer (o.neg selfReview))
    (o.both familyMatch (o.neg (o.both approve (o.either p0 p1))))

def canSubmitReviewVerdict := verdictAllowed (peerBool id)

theorem verdict_requires_independent_reviewer (r s f a x y : Bool)
    (h : canSubmitReviewVerdict r s f a x y = true) :
    r = true ∧ s = false ∧ f = true ∧ (a = true → x = false ∧ y = false) := by
  simp [canSubmitReviewVerdict, verdictAllowed, peerBool] at h
  grind

def renderVerdictGo : String :=
  peerGo "CanSubmitReviewVerdict" "reviewer, selfReview, familyMatch, approve, p0, p1 bool"
    (verdictAllowed (peerSyntax false) "reviewer" "selfReview" "familyMatch" "approve" "p0" "p1")

/-- Retain the existing sqlite_master bytes, including both error messages. -/
def renderVerdictGuardTrigger (update : Bool) : String :=
  let op := if update then "upd\nBEFORE UPDATE" else "ins\nBEFORE INSERT"
  "CREATE TRIGGER verdict_guard_" ++ op ++ " ON review_verdicts\n" ++
  "BEGIN\n" ++
  "  SELECT CASE\n" ++
  "    WHEN (\n" ++
  "      SELECT sm.collab_role FROM space_members sm\n" ++
  "      JOIN collab_chains cc ON cc.session_id = sm.session_id AND cc.project_id = sm.project_id\n" ++
  "      WHERE cc.chain_id = NEW.chain_id AND sm.principal_id = NEW.reviewer_principal_id\n" ++
  "    ) IS NOT 'reviewer'\n" ++
  "    OR NEW.reviewer_principal_id IS (SELECT lead_principal_id FROM collab_rounds WHERE chain_id = NEW.chain_id AND round_no = NEW.round_no)\n" ++
  "    THEN RAISE(ABORT, 'reviewer_principal_id must hold collab_role=reviewer and cannot self-review')\n" ++
  "    WHEN NEW.model_family IS NOT COALESCE(\n" ++
  "      (SELECT pc.model_family FROM principals p JOIN peer_connectors pc ON pc.connector_id = p.connector_id WHERE p.principal_id = NEW.reviewer_principal_id),\n" ++
  "      (SELECT rmf.model_family FROM run_model_families rmf WHERE rmf.chain_id = NEW.chain_id AND rmf.principal_id = NEW.reviewer_principal_id)\n" ++
  "    )\n" ++
  "    THEN RAISE(ABORT, 'review_verdicts.model_family must match bound peer_connector or recorded run_model_families')\n" ++
  "  END;\nEND;"

/-- #213. Signing is inclusive at the deadline. Claiming an external
    approval is strict, as in freshApproval. -/
def maySignAt (now idle hard challenge : Nat) : Bool :=
  decide (now ≤ idle ∧ now ≤ hard ∧ now ≤ challenge)

theorem signing_deadline (n : Nat) :
    maySignAt n n n n = true ∧ maySignAt (n+1) n n n = false ∧
    freshApproval true false n n = false := by
  simp [maySignAt, freshApproval, claimSpec, peerBool]

def renderRoundTrigger (update : Bool) : String :=
  let lead := "NEW.lead_principal_id"
  let chain := fun key => "(SELECT " ++ key ++ " FROM collab_chains WHERE chain_id = NEW.chain_id)"
  let model := "(SELECT pc.model_family FROM principals p JOIN peer_connectors pc ON pc.connector_id = p.connector_id WHERE p.principal_id = " ++ lead ++ ")"
  let prior := fun key => "(SELECT " ++ key ++ " FROM run_model_families WHERE chain_id = NEW.chain_id AND principal_id = " ++ lead ++ ")"
  -- Specialize the operation at generation time. Preserve sqlite_master.sql
  -- byte-for-byte for databases that already have the two triggers.
  let either := fun (a b : String) =>
    if a == "1" then a else if a == "0" then b else a ++ "\n  OR " ++ b
  let diff := fun a b => a ++ " IS NOT " ++ b
  let bad := roundRejected (fun a b => a ++ "\n       AND " ++ b) either
    (fun a => "(\n       " ++ a ++ "\n     )") diff (if update then "1" else "0")
    (diff lead (chain "lead_editor_principal_id")) (model ++ " IS NOT NULL")
    (model ++ " IS NULL") ("EXISTS " ++ prior "1") "NEW.lead_model_family"
    (chain "lead_model_family") model (prior "model_family")
  let (name, op, msg) := if update then
      ("collab_round_immutable", "UPDATE", "collab_rounds rows are immutable; open round_no + 1")
    else ("collab_round_guard_ins", "INSERT", "collab_rounds lead_principal_id and lead_model_family must match chain lead and bound model family")
  "CREATE TRIGGER " ++ name ++ "\nBEFORE " ++ op ++ " ON collab_rounds\n" ++
    (if bad == "1" then "" else "WHEN " ++ bad ++ "\n") ++
    "BEGIN SELECT RAISE(ABORT, '" ++ msg ++ "'); END;"

def renderSpaceGo : String :=
  let o := peerSyntax false
  let extExpr := canAllowExternalSpaceEgressSpec o "inferenceEgress" "channelEgress"
  let joinExpr := canJoinSpaceMemberSpec o "memberActive" "trustZone" "transport" "inferenceEgress" "channelEgress" "editorMode"
  peerGo "CanAllowExternalSpaceEgress" "inferenceEgress, channelEgress string" extExpr ++ "\n" ++
  peerGo "CanJoinSpaceMember" "memberActive bool, trustZone, transport, inferenceEgress, channelEgress, editorMode string" joinExpr

def renderSpaceMemberGuardTrigger (update : Bool) : String :=
  let o := peerSyntax true
  let rolesList := String.intercalate "," (activeSpaceMemberRoles.map (fun r => "'" ++ r ++ "'"))
  let memberActiveSQL := "EXISTS (SELECT 1 FROM project_members WHERE project_id = NEW.project_id AND principal_id = NEW.principal_id AND role IN (" ++ rolesList ++ "))"
  let tzSQL := "COALESCE((SELECT trust_zone FROM principals WHERE principal_id = NEW.principal_id), '')"
  let trSQL := "COALESCE((SELECT pc.transport FROM principals p JOIN peer_connectors pc ON pc.connector_id = p.connector_id WHERE p.principal_id = NEW.principal_id), '')"
  let infSQL := "COALESCE((SELECT inference_egress FROM projects WHERE id = NEW.project_id), '')"
  let chSQL := "COALESCE((SELECT channel_connector_egress FROM projects WHERE id = NEW.project_id), '')"
  let edSQL := "COALESCE(NEW.editor_mode, '')"
  let ok := canJoinSpaceMemberSpec o memberActiveSQL tzSQL trSQL infSQL chSQL edSQL
  "CREATE TRIGGER space_member_guard_" ++ (if update then "upd" else "ins") ++ "\n" ++
  "BEFORE " ++ (if update then "UPDATE" else "INSERT") ++ " ON space_members\n" ++
  "WHEN NOT " ++ ok ++ "\n" ++
  "BEGIN\n" ++
  "  SELECT RAISE(ABORT, 'space_member violates active membership, 2-axis egress policy, or workspace_worktree isolation');\n" ++
  "END;"

def renderRevokeCascadesSpaceMembersTrigger : String :=
  "CREATE TRIGGER revoke_cascades_space_members\n" ++
  "AFTER UPDATE OF role ON project_members\n" ++
  "WHEN NEW.role = 'revoked'\n" ++
  "BEGIN\n" ++
  "  DELETE FROM space_members WHERE project_id = NEW.project_id AND principal_id = NEW.principal_id;\n" ++
  "END;"

def renderExternalEffectsConsumeApprovalTrigger : String :=
  let extKindsSQL := String.intercalate "," (externalApprovalTargetKinds.map (fun k => "'" ++ k ++ "'"))
  "CREATE TRIGGER external_effects_consume_approval\n" ++
  "AFTER INSERT ON external_effects\n" ++
  "WHEN (NEW.approval_id IS NOT NULL AND NEW.approval_id != '')\n" ++
  "  OR (NEW.run_id IS NOT NULL AND NEW.run_id != NEW.run_id_audit)\n" ++
  "  OR (NEW.target_kind IN (" ++ extKindsSQL ++ ")\n" ++
  "      AND EXISTS (SELECT 1 FROM runs r WHERE r.run_id IN (NEW.run_id, NEW.run_id_audit) AND r.taint_class = 'external'))\n" ++
  "BEGIN\n" ++
  "  SELECT CASE\n" ++
  "    WHEN NEW.run_id IS NOT NULL AND NEW.run_id != NEW.run_id_audit\n" ++
  "    THEN RAISE(ABORT, 'external_effects.run_id must match run_id_audit')\n" ++
  "    WHEN NEW.approval_id IS NULL OR NEW.approval_id = ''\n" ++
  "    THEN RAISE(ABORT, 'external_effects from external-tainted run requires explicit approval_id')\n" ++
  "    WHEN NOT EXISTS (\n" ++
  "      SELECT 1 FROM approvals a\n" ++
  "       WHERE a.approval_id = NEW.approval_id\n" ++
  "         AND a.project_id = NEW.project_id\n" ++
  "         AND a.status = 'approved'\n" ++
  "         AND a.consumed_by_effect_id IS NULL\n" ++
  "         AND a.hard_expires_at > unixepoch()\n" ++
  "         AND " ++ runBindingSQL ++ "\n" ++
  "         AND a.canonical_args_hash != ''\n" ++
  "         AND a.canonical_args_hash = NEW.canonical_req_sha256\n" ++
  "    )\n" ++
  "    THEN RAISE(ABORT, 'external_effects.approval_id requires valid, unexpired, matching-hash/run unconsumed approval')\n" ++
  "  END;\n" ++
  "  UPDATE approvals\n" ++
  "     SET consumed_by_effect_id = NEW.effect_id\n" ++
  "   WHERE approval_id = NEW.approval_id AND consumed_by_effect_id IS NULL;\n" ++
  "END;"

def renderProjectEgressDowngradeEvictsExternalTrigger : String :=
  let o := peerSyntax true
  let ok := canAllowExternalSpaceEgressSpec o "COALESCE(NEW.inference_egress, '')" "COALESCE(NEW.channel_connector_egress, '')"
  "CREATE TRIGGER project_egress_downgrade_evicts_external\n" ++
  "AFTER UPDATE OF inference_egress, channel_connector_egress ON projects\n" ++
  "WHEN NOT " ++ ok ++ "\n" ++
  "BEGIN\n" ++
  "  DELETE FROM space_members\n" ++
  "   WHERE project_id = NEW.id\n" ++
  "     AND principal_id IN (SELECT principal_id FROM principals WHERE trust_zone = '" ++ peerCloud ++ "');\n" ++
  "  UPDATE external_effects\n" ++
  "     SET status = 'canceled_before_dispatch', durable_payload_json = NULL\n" ++
  "   WHERE project_id = NEW.id AND target_kind = 'peer_dispatch' AND status = 'prepared';\n" ++
  "END;"

def renderConsentRevocationCancelsPreparedPeerDispatchTrigger : String :=
  "CREATE TRIGGER consent_revocation_cancels_prepared_peer_dispatch\n" ++
  "AFTER UPDATE OF consent_external_ai ON space_members\n" ++
  "WHEN OLD.consent_external_ai = 1 AND NEW.consent_external_ai = 0\n" ++
  "BEGIN\n" ++
  "  UPDATE external_effects\n" ++
  "     SET status = 'canceled_before_dispatch', durable_payload_json = NULL\n" ++
  "   WHERE project_id = NEW.project_id AND session_id_audit = NEW.session_id\n" ++
  "     AND target_kind = 'peer_dispatch' AND status = 'prepared';\n" ++
  "END;"

/-! ## 3. Full Schema String CHECK Enum Registry (#118) -/

/-- Complete registry of all 49 string `CHECK (col IN (...))` columns in `db/schema.sql`,
    deriving shared domains (`taint_class`, `target_kind`, `action_scope`, FSM states)
    directly from the single-source IR definitions above. -/
def allSchemaEnumDomains : List SchemaEnumDomain :=
  [ { tableName := "principals", columnName := "principal_kind", allowedValues := ["human", "ai_peer", "system"] }
  , { tableName := "principals", columnName := "trust_zone", allowedValues := ["loopback", "trusted_lan", "external_cloud"] }
  , { tableName := "peer_connectors", columnName := "transport", allowedValues := ["vendor_api", "a2a", "signed_gateway", "local", "official_harness_acp"] }
  , { tableName := "peer_connectors", columnName := "auth_kind", allowedValues := peerAuthKinds }
  , { tableName := "peer_connectors", columnName := "trust_zone", allowedValues := ["loopback", "trusted_lan", "external_cloud"] }
  , { tableName := "projects", columnName := "inference_egress", allowedValues := ["loopback_only", "trusted_lan_only", "cloud_allowed"] }
  , { tableName := "projects", columnName := "channel_connector_egress", allowedValues := ["none", "allowlisted", "standard"] }
  , { tableName := "project_members", columnName := "role", allowedValues := ["owner", "admin", "member", "reviewer", "viewer", "revoked"] }
  , { tableName := "agent_profiles", columnName := "memory_scope", allowedValues := ["profile_project", "profile_global"] }
  , { tableName := "sessions", columnName := "space_kind", allowedValues := ["personal_dm", "shared_channel", "automation_run"] }
  , { tableName := "space_members", columnName := "collab_role", allowedValues := ["lead_editor", "reviewer", "observer"] }
  , { tableName := "space_members", columnName := "editor_mode", allowedValues := ["none", "artifact_only", "workspace_worktree"] }
  , { tableName := "collab_chains", columnName := "stage", allowedValues := collabChainsFSM.states }
  , { tableName := "runs", columnName := "role", allowedValues := ["main", "subagent"] }
  , { tableName := "runs", columnName := "taint_class", allowedValues := taintClassValues }
  , { tableName := "runs", columnName := "status", allowedValues := runsFSM.states }
  , { tableName := "collab_hops", columnName := "status", allowedValues := ["dispatched", "completed", "timed_out", "abstained", "failed", "fenced_stale_epoch"] }
  , { tableName := "review_verdicts", columnName := "verdict", allowedValues := ["approve", "request_changes", "abstain"] }
  , { tableName := "events", columnName := "kind", allowedValues := ["user_msg", "assistant_msg", "tool_call", "tool_result", "compaction", "compaction_verify", "approval_req", "approval_res", "artifact_ready", "route_decision", "human_takeover", "system_notice", "cancelled", "error"] }
  , { tableName := "events", columnName := "taint_class", allowedValues := taintClassValues }
  , { tableName := "run_spans", columnName := "kind", allowedValues := ["step", "model_call", "tool_call", "peer_dispatch", "approval_wait", "compaction", "route_decision", "effect_dispatch"] }
  , { tableName := "artifacts", columnName := "kind", allowedValues := ["file", "image", "audio", "video", "table", "diff", "screenshot", "tool_overflow"] }
  , { tableName := "artifacts", columnName := "upload_state", allowedValues := ["pending", "ready", "deleted"] }
  , { tableName := "topics", columnName := "classifier_source", allowedValues := ["local_auto", "manual"] }
  , { tableName := "topic_shares", columnName := "share_mode", allowedValues := ["snapshot_frozen"] }
  , { tableName := "external_effects", columnName := "target_kind", allowedValues := allTargetKinds }
  , { tableName := "external_effects", columnName := "status", allowedValues := externalEffectsFSM.states }
  , { tableName := "connectors", columnName := "status", allowedValues := ["pending_auth", "active", "token_expired", "revoked"] }
  , { tableName := "plan_quota_windows", columnName := "window_kind", allowedValues := ["rolling_5h", "weekly", "monthly", "monthly_api_credit"] }
  , { tableName := "plan_quota_windows", columnName := "source", allowedValues := ["vendor_header", "vendor_usage_api", "manual"] }
  , { tableName := "mcp_servers", columnName := "transport", allowedValues := ["stdio", "streamable_http"] }
  , { tableName := "mcp_servers", columnName := "source_kind", allowedValues := ["official_registry", "vendor_signed", "owner_built", "other"] }
  , { tableName := "mcp_servers", columnName := "status", allowedValues := ["quarantined", "enabled", "incompatible_isolated"] }
  , { tableName := "mcp_tool_pins", columnName := "side_effect_class", allowedValues := ["read", "write_local", "write_external", "destructive"] }
  , { tableName := "memory_quarantine", columnName := "status", allowedValues := ["pending", "applied", "rejected"] }
  , { tableName := "skill_quarantine", columnName := "status", allowedValues := ["pending", "approved", "rejected"] }
  , { tableName := "plugins", columnName := "status", allowedValues := ["installed", "enabled", "disabled", "incompatible_isolated"] }
  , { tableName := "automations", columnName := "trigger_kind", allowedValues := ["cron", "oneshot", "github_event", "inbound_mcp_schedule"] }
  , { tableName := "merge_policies", columnName := "allowed_actions", allowedValues := ["merge_only", "merge_and_release"] }
  , { tableName := "merge_queue", columnName := "status", allowedValues := mergeQueueFSM.states }
  , { tableName := "paired_devices", columnName := "device_kind", allowedValues := ["biometric_wearable", "smartphone_pwa", "desktop_cli", "web_browser"] }
  , { tableName := "paired_devices", columnName := "status", allowedValues := pairedDevicesFSM.states }
  , { tableName := "approvals", columnName := "required_role", allowedValues := ["owner", "admin", "member"] }
  , { tableName := "approvals", columnName := "action_scope", allowedValues := actionScopeValues }
  , { tableName := "approvals", columnName := "decision_mode", allowedValues := ["interactive", "delegated_policy"] }
  , { tableName := "approvals", columnName := "side_effect_class", allowedValues := ["read", "write_local", "write_external", "destructive"] }
  , { tableName := "approvals", columnName := "status", allowedValues := approvalsFSM.states }
  , { tableName := "approvals", columnName := "auth_assurance", allowedValues := ["session_token", "device_key", "hardware_biometric", "hardware_biometric_visual_diff", "delegated_policy"] }
  , { tableName := "release_ledgers", columnName := "release_stage", allowedValues := releaseStagesFSM.states }
  , { tableName := "release_ledgers", columnName := "post_release_smoke_status", allowedValues := ["pending", "passed", "failed", "yanked"] }
  , { tableName := "release_asset_receipts", columnName := "target_platform", allowedValues := ["darwin/arm64", "windows/arm64", "windows/amd64", "linux/arm64", "linux/amd64"] }
  , { tableName := "release_asset_receipts", columnName := "upload_status", allowedValues := ["uploaded", "smoke_verified", "hash_mismatch"] }
  , { tableName := "release_rechecks", columnName := "target_platform", allowedValues := ["darwin/arm64", "windows/arm64", "windows/amd64", "linux/arm64", "linux/amd64"] }
  , { tableName := "release_rechecks", columnName := "check_status", allowedValues := releaseRechecks.map (·.wire) }
  , { tableName := "defect_gate_ledger", columnName := "discovered_by_kind", allowedValues := ["cross_family_peer", "surprise_qa", "planted_fault", "human_review", "post_release_smoke"] }
  , { tableName := "defect_gate_ledger", columnName := "distilled_kind", allowedValues := ["lean_theorem", "sqlite_constraint", "ci_gate_test"] }
  , { tableName := "usage_ledger", columnName := "unit_kind", allowedValues := ["tokens", "audio_sec", "image_count", "video_sec", "fixed_call", "gpu_ms"] }
  , { tableName := "usage_ledger", columnName := "state", allowedValues := usageLedgerFSM.states }
  , { tableName := "api_idempotency", columnName := "state", allowedValues := ["in_progress", "completed"] }
  ]

/-! ## 4. Deterministic SQL & Go Emitters (#116) -/

def renderSQLTrigger (m : StateMachine) : String :=
  let pairs := m.transitions.filter (fun p => p.1 != p.2)
  let conds := pairs.map (fun p =>
    "      (OLD." ++ m.columnName ++ " = '" ++ p.1 ++ "' AND NEW." ++ m.columnName ++ " = '" ++ p.2 ++ "')")
  "CREATE TRIGGER " ++ m.triggerName ++ "\n" ++
  "BEFORE UPDATE OF " ++ m.columnName ++ " ON " ++ m.tableName ++ "\n" ++
  "WHEN OLD." ++ m.columnName ++ " != NEW." ++ m.columnName ++ "\n" ++
  "  AND NOT (\n" ++
  String.intercalate "\n    OR\n" conds ++ "\n" ++
  "  )\n" ++
  "BEGIN\n" ++
  "  SELECT RAISE(ABORT, '" ++ m.tableName ++ "." ++ m.columnName ++ " illegal FSM transition');\n" ++
  "END;"

def receiptPrefixes := ["res:", "settled_unknown:", "reconciled:"]
def nonRefundable := ["confirmed", "reconcile_required"]
def jointAllowed (status : String) (linked refunded : Bool) : Bool :=
  !(linked && refunded && nonRefundable.contains status)

def jointVectors : List (String × String × Bool) := receiptPrefixes.flatMap fun pre =>
  (nonRefundable ++ ["failed"]).map fun status => (pre, status, jointAllowed status true true)

private def jointConflict (e u : String) : String :=
  let receipts := receiptPrefixes.map fun pre => "'" ++ pre ++ "' || " ++ u ++ ".reservation_id"
  u ++ ".state = 'refunded' AND " ++ e ++ ".external_receipt_id IN (" ++ String.intercalate ", " receipts ++
  ")\n           AND " ++ e ++ ".status IN (" ++ String.intercalate ", " (nonRefundable.map fun s => "'" ++ s ++ "'") ++ ")"

inductive AmountRule where
  | zero | full | upToCap

def amountRule : String → AmountRule
  | "reserved" | "refunded" => .zero
  | "settled_uncancelable_unknown" => .full
  | _ => .upToCap

def validAmount (state : String) (reserved settled : Nat) : Bool :=
  decide (settled ≤ reserved) && match amountRule state with
  | .zero => settled == 0
  | .full => settled == reserved
  | .upToCap => true

-- #255: changing the authorized amount is never a settlement. #258: a
-- completed payment cannot be revised by a same-state UPDATE either.
def validAmountUpdate (oldState : String) (oldCap oldPaid : Nat)
    (state : String) (cap paid : Nat) : Bool :=
  oldCap == cap && (oldState != "settled" || oldPaid == paid) && validAmount state cap paid

def amountViolation (p : String) : String :=
  let paid := p ++ "settled_micro_usd"
  let cap := p ++ "reserved_micro_usd"
  let rules := ["reserved", "refunded", "settled_uncancelable_unknown"]
  paid ++ " < 0\n  OR " ++ paid ++ " > " ++ cap ++
  "\n  OR typeof(" ++ paid ++ ") != 'integer' OR typeof(" ++ cap ++ ") != 'integer'" ++
  String.join (rules.map fun state =>
    let rhs := match amountRule state with
      | .zero => "0"
      | .full => cap
      | .upToCap => paid
    "\n  OR (" ++ p ++ "state = '" ++ state ++ "' AND " ++ paid ++ " != " ++ rhs ++ ")")

def storeBindings : String :=
  "// Code generated by leanrein-gen --emit-store. DO NOT EDIT.\npackage store\n\n" ++
  ProtocolComposition.goEncoder ++ "\nconst invalidUsage = `SELECT EXISTS(SELECT 1 FROM usage_ledger WHERE " ++
  amountViolation "" ++ ")`\n"

def renderUsageLedgerJointInvariantTrigger (insert : Bool) : String :=
  "CREATE TRIGGER usage_ledger_joint_invariant_guard" ++ (if insert then "_ins\nBEFORE INSERT" else "\nBEFORE UPDATE") ++ " ON usage_ledger\n" ++
  "WHEN " ++ amountViolation "NEW." ++ "\n" ++
  (if insert then "" else
    "  OR NEW.reserved_micro_usd != OLD.reserved_micro_usd\n" ++
    "  OR (OLD.state = 'settled' AND NEW.settled_micro_usd != OLD.settled_micro_usd)\n") ++
  "  OR EXISTS (SELECT 1 FROM external_effects e WHERE " ++ jointConflict "e" "NEW" ++ ")\n" ++
  "BEGIN\n  SELECT RAISE(ABORT, 'usage_ledger joint invariant violation');\nEND;"

-- INSERT is prepared-only. Check both status and receipt-only UPDATEs.
def reverseJointTrigger : String :=
  "CREATE TRIGGER external_effects_joint_guard\nBEFORE UPDATE OF status,external_receipt_id ON external_effects\n" ++
  -- Seek by the reservation primary key even on a long-lived ledger.
  "WHEN EXISTS (SELECT 1 FROM usage_ledger u WHERE u.reservation_id = substr(NEW.external_receipt_id, instr(NEW.external_receipt_id, ':')+1)\n" ++
  "       AND " ++ jointConflict "NEW" "u" ++ ")\n" ++
  "BEGIN SELECT RAISE(ABORT, 'external_effects joint invariant violation'); END;"

/- #216. Both renderers consume total Boolean facts. SQL lookups use IS so
   a missing connector or principal cannot turn a rejection into NULL. -/
def bindPeer {α β} (o : PeerOps α β) (ai bound enabled sameZone : α) : α :=
  o.either (o.neg ai) (o.both bound (o.both enabled sameZone))

def bindACP {α β} (o : PeerOps α β) (acp human : α) : α :=
  o.either (o.neg acp) human

def assignRole {α β} (o : PeerOps α β) (owner admin human : α) : α :=
  o.either (o.neg (o.either owner admin)) human

def mutateOwner {α β} (o : PeerOps α β) (owner remains sameProject other : α) : α :=
  o.either (o.neg owner) (o.either (o.both remains sameProject) other)

theorem peer_binding_sound (b e z : Bool)
    (h : bindPeer (peerBool id) true b e z = true) : b ∧ e ∧ z := by
  simpa [bindPeer, peerBool] using h

theorem acp_human_owner (h : Bool) (ok : bindACP (peerBool id) true h = true) : h := by
  simpa [bindACP, peerBool] using ok

theorem nonhuman_role (x y : Bool) (ok : assignRole (peerBool id) x y false = true) :
    x = false ∧ y = false := by
  simpa [assignRole, peerBool] using ok

theorem last_owner_stays (r s : Bool)
    (ok : mutateOwner (peerBool id) true r s false = true) : r ∧ s := by
  simpa [mutateOwner, peerBool] using ok

def renderPrincipalGuardsGo : String :=
  let o := peerSyntax false
  peerGo "CanBindAIPeerConnector" "ai, bound, enabled, sameZone bool"
    (bindPeer o "ai" "bound" "enabled" "sameZone") ++ "\n" ++
  peerGo "CanBindACPOwner" "acp, human bool" (bindACP o "acp" "human") ++ "\n" ++
  peerGo "CanAssignProjectRole" "owner, admin, human bool"
    (assignRole o "owner" "admin" "human") ++ "\n" ++
  peerGo "CanMutateProjectOwner" "owner, remains, sameProject, other bool"
    (mutateOwner o "owner" "remains" "sameProject" "other")

private def principalGuard (name event tableName allowed msg : String) : String :=
  "CREATE TRIGGER " ++ name ++ "\nBEFORE " ++ event ++ " ON " ++ tableName ++
  "\nWHEN NOT (" ++ allowed ++ ")\nBEGIN SELECT RAISE(ABORT, '" ++ msg ++ "'); END;"

def principalGuards (upd : Bool) : List String :=
  let o := peerSyntax true
  let suffix := if upd then "_upd" else "_ins"
  let event := fun fields => if upd then "UPDATE" ++ fields else "INSERT"
  let conn := fun field => "(SELECT " ++ field ++ " FROM peer_connectors WHERE connector_id = NEW.connector_id)"
  let human := fun field => "(SELECT principal_kind FROM principals WHERE principal_id = NEW." ++ field ++ ") IS 'human'"
  let owner := "NEW.role IS 'owner'"
  -- REPLACE can delete a conflicting row without firing DELETE triggers.
  let collision := "EXISTS (SELECT 1 FROM project_members WHERE project_id = NEW.project_id AND principal_id = NEW.principal_id AND role = 'owner')"
  let another := fun project person =>
    "EXISTS (SELECT 1 FROM project_members WHERE project_id = " ++ project ++
    " AND role = 'owner' AND principal_id IS NOT " ++ person ++ ")"
  let keepTarget := mutateOwner o collision owner "1" (another "NEW.project_id" "NEW.principal_id")
  let role := assignRole o owner "NEW.role IS 'admin'" (human "principal_id")
  [ principalGuard ("ai_peer_requires_connector" ++ suffix) (event "") "principals"
      (bindPeer o "NEW.principal_kind IS 'ai_peer'" "NEW.connector_id IS NOT NULL"
        (conn "enabled" ++ " IS 1") ("NEW.trust_zone IS " ++ conn "trust_zone"))
      "ai_peer must bind an enabled peer_connector and inherit its trust_zone"
  , principalGuard ("acp_owner_must_be_human" ++ suffix) (event " OF owner_principal_id, transport") "peer_connectors"
      (bindACP o "NEW.transport IS 'official_harness_acp'" (human "owner_principal_id"))
      "official_harness_acp connector must bind a single human owner_principal_id"
  , principalGuard ("ai_peer_no_admin" ++ suffix) (event " OF role, principal_id, project_id") "project_members"
      (o.both role keepTarget)
      (if upd then "non-human principal cannot be promoted to owner or admin" else "non-human principal cannot hold owner or admin role")
  , if upd then
      principalGuard "project_last_owner_guard_upd" "UPDATE OF role, project_id, principal_id" "project_members"
        (mutateOwner o "OLD.role IS 'owner'" owner "NEW.project_id IS OLD.project_id"
          "EXISTS (SELECT 1 FROM project_members WHERE project_id = OLD.project_id AND role = 'owner' AND principal_id IS NOT OLD.principal_id AND (NEW.project_id IS NOT OLD.project_id OR principal_id IS NOT NEW.principal_id))")
        "cannot demote or revoke last project owner"
    else
      principalGuard "project_last_owner_guard_del" "DELETE" "project_members"
        (mutateOwner o "OLD.role IS 'owner'" "0" "0" (another "OLD.project_id" "OLD.principal_id"))
        "cannot delete last project owner" ]

def snapshotTrigger (update : Bool) : String :=
  let ok := SessionRun.snapshotRule (peerSyntax true).both
    "e.event_id = NEW.source_event_id" "ts.project_id = NEW.project_id"
    "e.session_id = ts.source_session_id" "e.event_id <= ts.frozen_max_event_id"
  let missing := "NOT EXISTS (SELECT 1 FROM topic_shares ts JOIN events e ON ts.share_id = NEW.share_id\n" ++
    "     WHERE " ++ ok ++ ")"
  let clean := "NEW.artifact_id IS NULL\n" ++
    "       AND NEW.excerpt_text = '[deleted_by_author]'"
  let scrub := "NEW.scrubbed_tombstone = 1 AND " ++ clean ++ "\n" ++
    "       AND NEW.share_id IS OLD.share_id AND NEW.project_id IS OLD.project_id\n" ++
    "       AND NEW.source_event_id IS OLD.source_event_id"
  "CREATE TRIGGER topic_share_item_bounds_" ++ (if update then
    "upd\nBEFORE UPDATE OF share_id, project_id, source_event_id, artifact_id, excerpt_text, scrubbed_tombstone ON topic_share_items\n" ++
    "WHEN NOT (" ++ scrub ++ ") AND (NEW.scrubbed_tombstone = 1 OR OLD.scrubbed_tombstone = 1 OR " ++ missing ++ ")\n" ++
    "BEGIN SELECT RAISE(ABORT, 'topic_share_item must reference a valid<=frozen_max source_event and tombstones are irreversible'); END;"
  else "ins\nBEFORE INSERT ON topic_share_items\nWHEN (NEW.scrubbed_tombstone = 1 AND NOT (" ++ clean ++ ")) OR " ++ missing ++ "\n" ++
    "BEGIN SELECT RAISE(ABORT, 'topic_share_item source_event_id must belong to source_session and be <= frozen_max_event_id'); END;")

def renderBoundaryGo : String :=
  let both := (peerSyntax false).both
  "const MCPAdmission = \"" ++ ProtocolComposition.table ++ "\"\n" ++
  "const MCPAlphabet = \"" ++ McpBoundary.alphabet ++ "\"\n" ++
  "const MCPSlotExtra = \"" ++ McpBoundary.extraSlot ++ "\"\n" ++
  "const MCPPrincipalExtra = \"" ++ McpBoundary.extraPrincipal ++ "\"\n" ++
  "const MCPMaxTokens = " ++ toString McpBoundary.maxTokens ++ "\n" ++
  "const MCPDefaultTokens = " ++ toString McpBoundary.defaultTokens ++ "\n" ++
  "const MCPMaxName = " ++ toString McpBoundary.maxName ++ "\n" ++
  "const MCPMaxBytes = " ++ toString McpBoundary.maxBytes ++ "\n" ++
  "const MCPMaxDepth = " ++ toString McpBoundary.maxDepth ++ "\n" ++
  "const StreamCursorDigits = " ++ toString (toString StreamReplayLts.maxId).length ++ "\n\n" ++
  peerGo "ValidSnapshotEvent" "found, sameProject, source, within bool"
    (SessionRun.snapshotRule both "found" "sameProject" "source" "within") ++ "\n" ++
  peerGo "CanConsultMCP" "peer, model, run, tokens bool"
    (McpBoundary.access both "peer" "model" "run" "tokens") ++ "\n" ++
  peerGo "CanScheduleMCP" "automation, slot, encoded, bounded bool"
    (McpBoundary.access both "automation" "slot" "encoded" "bounded") ++ "\n" ++
  peerGo "CanCollectMCP" "valid, caller, project, active bool"
    (McpBoundary.access both "valid" "caller" "project" "active") ++ "\n" ++
  peerGo "ResolveStreamResumeCursor" "queryOK, headerOK, consistent bool"
    (StreamReplayLts.resumeGuard both "queryOK" "headerOK" "consistent")

def renderAllSQLTriggersBlock : String :=
  "-- BEGIN LEAN-GENERATED SSOT TRIGGERS (DO NOT EDIT; generated by `lake exe leanrein-gen --emit-sql-triggers`)\n" ++
  String.intercalate "\n\n" (allStateMachines.map renderSQLTrigger ++
    principalGuards false ++ principalGuards true ++ bindingGuards ++
    [ snapshotTrigger false, snapshotTrigger true
    , renderUsageLedgerJointInvariantTrigger false, renderUsageLedgerJointInvariantTrigger true
    , reverseJointTrigger, renderMergeClaim false, renderMergeClaim true, releaseClaim
    , renderPeerTrigger false
    , renderPeerTrigger true
    , renderApprovalRoleGuardTrigger false
    , renderApprovalRoleGuardTrigger true
    , renderPairedDeviceGuardTrigger false
    , renderPairedDeviceGuardTrigger true
    , renderOwnerPlaybookGuardTrigger false
    , renderOwnerPlaybookGuardTrigger true
    , renderMergePolicyOwnerTrigger false
    , renderMergePolicyOwnerTrigger true
    , renderOwnerChangeRevokesMergePoliciesTrigger
    , renderEditorTrigger false
    , renderEditorTrigger true
    , renderVerdictGuardTrigger false, renderVerdictGuardTrigger true
    , renderRoundTrigger false
    , renderRoundTrigger true
    , renderRecheckTrigger
    , renderPublicationTriggers
    , renderSpaceMemberGuardTrigger false
    , renderSpaceMemberGuardTrigger true
    , renderRevokeCascadesSpaceMembersTrigger
    , renderExternalEffectsConsumeApprovalTrigger
    , renderProjectEgressDowngradeEvictsExternalTrigger
    , renderConsentRevocationCancelsPreparedPeerDispatchTrigger
    ]) ++ "\n" ++
  "-- END LEAN-GENERATED SSOT TRIGGERS\n"

private def renderGoTransitionFn (fnName : String) (ensuresDoc : String) (m : StateMachine) : String :=
  -- Group `from` states that share the exact same target set so Go & go2lean stay compact and fast.
  let activeFroms := m.states.filter (fun f => m.transitions.any (fun p => p.1 == f))
  let targetsOf (f : String) : List String :=
    (m.transitions.filter (fun p => p.1 == f)).map Prod.snd
  let groups : List (List String × List String) :=
    activeFroms.foldl (fun acc f =>
      let tgts := targetsOf f
      match acc.findIdx? (fun g => g.2 == tgts) with
      | some idx => acc.modify idx (fun g => (g.1 ++ [f], g.2))
      | none     => acc ++ [([f], tgts)]
    ) []
  let blocks := groups.map (fun (froms, tgts) =>
    let fromCond := String.intercalate " || " (froms.map (fun f => "from == \"" ++ f ++ "\""))
    let tgtChecks := tgts.map (fun t => "\t\tif to == \"" ++ t ++ "\" {\n\t\t\treturn true\n\t\t}")
    "\tif " ++ fromCond ++ " {\n" ++
    String.intercalate "\n" tgtChecks ++ "\n" ++
    "\t\treturn false\n\t}")
  ensuresDoc ++
  "func " ++ fnName ++ "(from, to string) bool {\n" ++
  String.intercalate "\n" blocks ++ "\n" ++
  "\treturn false\n" ++
  "}\n"

/-- Generate both the postcondition and the executable checks from the same
    required evidence. Go2Lean checks equivalence on all Boolean inputs. -/
private def requireEvidence (name : String) (fields : List String) : String :=
  "//lean:ensures result == (" ++ String.intercalate " && " fields ++ ")\n" ++
  "func " ++ name ++ "(" ++ String.intercalate ", " fields ++ " bool) bool {\n" ++
  String.join (fields.map fun f => "\tif !" ++ f ++ " {\n\t\treturn false\n\t}\n") ++
  "\treturn true\n}\n"

def renderGoMachines : String :=
  "// Code generated by `lake exe leanrein-gen --emit-go-machines` from spec/LeanRein/SSOTIr.lean. DO NOT EDIT.\n" ++
  "package policy\n\n" ++
  "// IsTerminalRunStatus reports whether a run status is absorbing (no further transitions).\n" ++
  "//\n" ++
  "//lean:ensures result == (status == \"completed\" || status == \"cancelled\" || status == \"failed\")\n" ++
  "func IsTerminalRunStatus(status string) bool {\n" ++
  "\treturn status == \"completed\" || status == \"cancelled\" || status == \"failed\"\n" ++
  "}\n\n" ++
  "// CanStepRunStatus reports whether a run may execute another agent step (#116).\n" ++
  "// Frozen states (`reconcile_required` + terminals) cannot be stepped.\n" ++
  "//\n" ++
  "//lean:ensures (status == \"reconcile_required\" || status == \"completed\" || status == \"cancelled\" || status == \"failed\") ==> !result\n" ++
  "func CanStepRunStatus(status string) bool {\n" ++
  "\treturn status == \"queued\" || status == \"running\" || status == \"waiting_approval\" || status == \"waiting_human_browser\"\n" ++
  "}\n\n" ++
  renderGoTransitionFn "CanTransitionRunStatus"
    ("// CanTransitionRunStatus enforces the Lean SSOTIr runs.status FSM transition table (#116).\n" ++
     "//\n" ++
     "//lean:ensures (from == \"completed\" || from == \"cancelled\" || from == \"failed\") ==> !result\n" ++
     "//lean:ensures (from == \"reconcile_required\" && to != \"cancelled\") ==> !result\n")
    runsFSM ++ "\n" ++
  renderGoTransitionFn "CanTransitionApprovalStatus"
    ("// CanTransitionApprovalStatus enforces the Lean SSOTIr approvals.status FSM transition table (#116).\n" ++
     "//\n" ++
     "//lean:ensures result == (from == \"pending\" && (to == \"approved\" || to == \"rejected\" || to == \"expired\"))\n")
    approvalsFSM ++ "\n" ++
  renderGoTransitionFn "CanFinalizeEffect"
    ("// CanFinalizeEffect enforces the Lean SSOTIr external_effects.status FSM transition table (#116).\n" ++
     "//\n" ++
     "//lean:ensures (from == \"canceled_before_dispatch\" || from == \"confirmed\" || from == \"failed\") ==> !result\n")
    externalEffectsFSM ++ "\n" ++
  renderGoTransitionFn "CanTransitionUsageState"
    ("// CanTransitionUsageState enforces the Lean SSOTIr usage_ledger.state FSM transition table (#134).\n" ++
     "//\n" ++
     "//lean:ensures result == (from == \"reserved\" && (to == \"settled\" || to == \"settled_uncancelable_unknown\" || to == \"refunded\"))\n")
    usageLedgerFSM ++ "\n" ++
  "// CanSettleUsage checks the original authorization and the final charge (#255).\n" ++
  "//\n" ++
  "//lean:ensures result == (paid >= 0 && paid <= reserved && (((state == \"reserved\" || state == \"refunded\") && paid == 0) || state == \"settled\" || (state == \"settled_uncancelable_unknown\" && paid == reserved)))\n" ++
  "func CanSettleUsage(reserved, paid int64, state string) bool {\n" ++
  "\treturn paid >= 0 && paid <= reserved && (" ++
  String.intercalate " || " (usageLedgerFSM.states.map fun st =>
    let test := "state == \"" ++ st ++ "\""
    match amountRule st with
    | .zero => "(" ++ test ++ " && paid == 0)"
    | .full => "(" ++ test ++ " && paid == reserved)"
    | .upToCap => test) ++ ")\n}\n\n" ++
  "// CanRefundLedgerForEffect enforces the Lean SSOTIr PeerDispatchJointState invariant (#134):\n" ++
  "// a usage_ledger reservation linked to a confirmed or reconcile_required external_effect must never be refunded.\n" ++
  "//\n" ++
  "//lean:ensures (effectStatus == \"confirmed\" || effectStatus == \"reconcile_required\") ==> !result\n" ++
  "func CanRefundLedgerForEffect(effectStatus string) bool {\n" ++
  "\treturn " ++ String.intercalate " && " (nonRefundable.map fun st => "effectStatus != \"" ++ st ++ "\"") ++ "\n" ++
  "}\n\n" ++
  "// IsTerminalReleaseStage reports whether a release_ledgers.release_stage is absorbing (#147).\n" ++
  "//\n" ++
  "//lean:ensures result == (stage == \"yanked\")\n" ++
  "func IsTerminalReleaseStage(stage string) bool {\n" ++
  "\treturn stage == \"yanked\"\n" ++
  "}\n\n" ++
  renderGoTransitionFn "CanTransitionReleaseStage"
    ("// CanTransitionReleaseStage enforces the Lean SSOTIr release_ledgers.release_stage FSM (#147).\n" ++
     "//\n" ++
     "//lean:ensures from == \"yanked\" ==> !result\n" ++
     "//lean:ensures (from == \"published\" && to != \"yanked\") ==> !result\n")
    releaseStagesFSM ++ "\n" ++
  "// IsTerminalMergeQueueStatus reports whether a merge_queue.status is absorbing (#147).\n" ++
  "//\n" ++
  "//lean:ensures result == (status == \"merged\" || status == \"aborted\")\n" ++
  "func IsTerminalMergeQueueStatus(status string) bool {\n" ++
  "\treturn status == \"merged\" || status == \"aborted\"\n" ++
  "}\n\n" ++
  renderGoTransitionFn "CanTransitionMergeQueueStatus"
    ("// CanTransitionMergeQueueStatus enforces the Lean SSOTIr merge_queue.status FSM (#147).\n" ++
     "//\n" ++
     "//lean:ensures (from == \"merged\" || from == \"aborted\") ==> !result\n")
    mergeQueueFSM ++ "\n" ++
  "// IsTerminalCollabChainStage reports whether a collab_chains.stage is absorbing (#147).\n" ++
  "//\n" ++
  "//lean:ensures result == (stage == \"completed\" || stage == \"aborted\")\n" ++
  "func IsTerminalCollabChainStage(stage string) bool {\n" ++
  "\treturn stage == \"completed\" || stage == \"aborted\"\n" ++
  "}\n\n" ++
  renderGoTransitionFn "CanTransitionCollabChainStage"
    ("// CanTransitionCollabChainStage enforces the Lean SSOTIr collab_chains.stage FSM (#147).\n" ++
     "//\n" ++
     "//lean:ensures (from == \"completed\" || from == \"aborted\") ==> !result\n")
    collabChainsFSM ++ "\n" ++
  "// IsPairedDeviceActive reports whether a paired_devices.status is active (#151).\n" ++
  "//\n" ++
  "//lean:ensures result == (status == \"active\")\n" ++
  "func IsPairedDeviceActive(status string) bool {\n" ++
  "\treturn status == \"active\"\n" ++
  "}\n\n" ++
  "// IsTerminalPairedDeviceStatus reports whether a paired_devices.status is absorbing (#151).\n" ++
  "//\n" ++
  "//lean:ensures result == (status == \"revoked\")\n" ++
  "func IsTerminalPairedDeviceStatus(status string) bool {\n" ++
  "\treturn status == \"revoked\"\n" ++
  "}\n\n" ++
  renderGoTransitionFn "CanTransitionPairedDeviceStatus"
    ("// CanTransitionPairedDeviceStatus enforces the Lean SSOTIr paired_devices.status FSM (#151).\n" ++
     "//\n" ++
     "//lean:ensures result == (from == \"active\" && to == \"revoked\")\n")
    pairedDevicesFSM ++ "\n" ++
  requireEvidence "CanResumeParkedRun" ["waiting", "agentControl", "supplied", "sameRequest", "approved"] ++ "\n" ++
  requireEvidence "CanRecordCanary" ["admin", "nonnegative", "withinScale"] ++ "\n" ++
  requireEvidence "CanReturnToolArtifact" ["readOK", "sizeOK", "digestOK"] ++ "\n" ++ renderPeerGo ++ "\n" ++ renderApprovalGo ++ "\n" ++
  "// CanContinueBoundedScan enforces the Lean LoopGuards bounded scan guard (#169).\n" ++
  "//\n" ++
  "//lean:ensures result == (visited >= 0 && limit >= 0 && visited < limit)\n" ++
  "func CanContinueBoundedScan(visited, limit int) bool {\n" ++
  "\treturn visited >= 0 && limit >= 0 && visited < limit\n" ++
  "}\n\n" ++
  "// CanContinueProgressScan enforces the Lean LoopGuards overflow-checked progress scan guard (#169).\n" ++
  "//\n" ++
  "//lean:ensures result == (!overflowed && visited >= 0 && limit >= 0 && visited < limit)\n" ++
  "func CanContinueProgressScan(visited, limit int, overflowed bool) bool {\n" ++
  "\treturn !overflowed && visited >= 0 && limit >= 0 && visited < limit\n" ++
  "}\n\n" ++
  "// CanRetryStep enforces the Lean LoopGuards bounded retry cap (#169).\n" ++
  "//\n" ++
  "//lean:ensures result == (retryable && attempt >= 0 && maxAttempts >= 0 && attempt < maxAttempts)\n" ++
  "func CanRetryStep(attempt, maxAttempts int, retryable bool) bool {\n" ++
  "\treturn retryable && attempt >= 0 && maxAttempts >= 0 && attempt < maxAttempts\n" ++
  "}\n\n" ++
  "// CanCompareReplayRuns enforces the Lean ReplayAudit config-fingerprint gate (#168).\n" ++
  "//\n" ++
  "//lean:ensures result == (fpA != \"\" && fpA == fpB)\n" ++
  "func CanCompareReplayRuns(fpA, fpB string) bool {\n" ++
  "\treturn fpA != \"\" && fpA == fpB\n" ++
  "}\n\n" ++
  "// ClassifyReplayDecision enforces the Lean ReplayAudit mutually-exclusive terminal decision classifier (#168).\n" ++
  "//\n" ++
  "//lean:ensures result == \"approved_completed\" || result == \"denied_approval\" || result == \"denied_budget\" || result == \"denied_egress\" || result == \"denied_peer_dispatch\" || result == \"halted_loop\" || result == \"cancelled\" || result == \"failed_other\"\n" ++
  "func ClassifyReplayDecision(status, stopReason, denyDomain string) string {\n" ++
  "\tif status == \"cancelled\" {\n" ++
  "\t\treturn \"cancelled\"\n" ++
  "\t}\n" ++
  "\tif stopReason == \"loop_detected\" || stopReason == \"max_turns\" || stopReason == \"max_tool_calls\" {\n" ++
  "\t\treturn \"halted_loop\"\n" ++
  "\t}\n" ++
  "\tif denyDomain == \"approval\" || stopReason == \"waiting_approval\" {\n" ++
  "\t\treturn \"denied_approval\"\n" ++
  "\t}\n" ++
  "\tif denyDomain == \"budget\" || stopReason == \"budget_exhausted\" {\n" ++
  "\t\treturn \"denied_budget\"\n" ++
  "\t}\n" ++
  "\tif denyDomain == \"egress\" {\n" ++
  "\t\treturn \"denied_egress\"\n" ++
  "\t}\n" ++
  "\tif denyDomain == \"peer_dispatch\" {\n" ++
  "\t\treturn \"denied_peer_dispatch\"\n" ++
  "\t}\n" ++
  "\tif status == \"completed\" {\n" ++
  "\t\treturn \"approved_completed\"\n" ++
  "\t}\n" ++
  "\treturn \"failed_other\"\n" ++
  "}\n\n" ++ renderGovernanceGo ++ "\n" ++ renderSpaceGo ++ "\n" ++ renderEditorGo ++ "\n" ++ renderVerdictGo ++ "\n" ++ renderRoundGo ++ "\n" ++
  renderPrincipalGuardsGo ++ "\n" ++ renderRecheckGo ++ "\n" ++ renderReceiptGo ++ "\n" ++ renderBoundaryGo

/-! ## 5. Formal SSOT IR Proofs (`by decide`, zero sorry) -/

theorem all_fsms_well_formed :
    allStateMachines.all StateMachine.wf = true := by
  decide

theorem run_reconcile_cancel_only :
    runsFSM.states.all (fun toS =>
      runsFSM.canTransition "reconcile_required" toS == (toS == "cancelled")) = true := by
  decide

theorem run_reconcile_cannot_step :
    runsFSM.canStep "reconcile_required" = false ∧
    runsFSM.canStep "completed" = false ∧
    runsFSM.canStep "cancelled" = false ∧
    runsFSM.canStep "failed" = false := by
  decide

theorem all_fsm_terminals_absorbing :
    allStateMachines.all (fun m =>
      m.terminalStates.all (fun t =>
        m.states.all (fun toS => !(m.canTransition t toS)))) = true := by
  decide

theorem approvals_pending_only_transitions :
    approvalsFSM.states.all (fun fromS =>
      approvalsFSM.states.all (fun toS =>
        approvalsFSM.canTransition fromS toS ==
          (fromS == "pending" && (toS == "approved" || toS == "rejected" || toS == "expired")))) = true := by
  decide

theorem effect_terminal_and_reconcile_sound :
    externalEffectsFSM.canTransition "canceled_before_dispatch" "confirmed" = false ∧
    externalEffectsFSM.canTransition "confirmed" "dispatched_unknown" = false ∧
    externalEffectsFSM.canTransition "failed" "confirmed" = false ∧
    externalEffectsFSM.canTransition "reconcile_required" "confirmed" = true ∧
    externalEffectsFSM.canTransition "reconcile_required" "failed" = true ∧
    externalEffectsFSM.canTransition "reconcile_required" "prepared" = false := by
  decide

theorem taint_domain_strictly_ranked :
    taintRankOf "none" = 0 ∧
    taintRankOf "repo_pinned" = 1 ∧
    taintRankOf "external" = 2 ∧
    taintRankOf "unknown_fail_closed" = 2 := by
  decide

theorem schema_enum_registry_complete :
    allSchemaEnumDomains.length = 59 ∧
    allSchemaEnumDomains.all (fun d => d.allowedValues.length > 0) = true ∧
    externalApprovalTargetKinds.length = 9 ∧
    allTargetKinds.length = 11 := by
  decide

/-! ## 6. Atomic Peer Dispatch x Budget Reservation Joint State Machine (#131) -/

/-- Closed set of all committed `(external_effects.status, usage_ledger.state, resLinked)`
    states reachable under `PrepareReserveAndDispatchPeerAtomic`.
    Notice that `(prepared, reserved, false)` is structurally UNREPRESENTABLE. -/
inductive PeerDispatchJointState where
  | none                 -- pre-commit / rolled back (0 effects, 0 reservations)
  | failedNoRes          -- budget rejected atomically: effect=failed, 0 reservations (#100)
  | dispatchedReserved   -- single-Tx commit: effect=dispatched_unknown + res:<id> + ledger=reserved (#131)
  | confirmedSettled     -- effect=confirmed + ledger=settled
  | unknownSettled       -- effect=dispatched_unknown(settled_unknown) + ledger=settled_uncancelable_unknown
  | preSendRefunded      -- effect=canceled_before_dispatch + ledger=refunded
  | reconciledUnknown    -- crash recovery: effect=reconcile_required + ledger=settled_uncancelable_unknown (#129)
  deriving DecidableEq, Repr

def allPeerJointStates : List PeerDispatchJointState :=
  [ .none, .failedNoRes, .dispatchedReserved, .confirmedSettled
  , .unknownSettled, .preSendRefunded, .reconciledUnknown ]

def PeerDispatchJointState.hasActiveReservation : PeerDispatchJointState → Bool
  | .dispatchedReserved => true
  | _                   => false

def PeerDispatchJointState.isDispatchedAndLinked : PeerDispatchJointState → Bool
  | .dispatchedReserved => true
  | _                   => false

def peerJointRecoverExpired : PeerDispatchJointState → PeerDispatchJointState
  | .dispatchedReserved => .reconciledUnknown
  | s                   => s

def peerJointBudgetReject : PeerDispatchJointState → PeerDispatchJointState
  | .none => .failedNoRes
  | s     => s

theorem peer_joint_no_orphan_reserved :
    allPeerJointStates.all (fun s =>
      !(s.hasActiveReservation) || s.isDispatchedAndLinked) = true := by
  decide

theorem peer_joint_recovery_idempotent :
    allPeerJointStates.all (fun s =>
      peerJointRecoverExpired (peerJointRecoverExpired s) == peerJointRecoverExpired s) = true ∧
    peerJointRecoverExpired .confirmedSettled = .confirmedSettled ∧
    peerJointRecoverExpired .unknownSettled = .unknownSettled ∧
    peerJointRecoverExpired .failedNoRes = .failedNoRes := by
  decide

theorem peer_joint_budget_reject_zero_res :
    (peerJointBudgetReject .none).hasActiveReservation = false ∧
    peerJointBudgetReject .none = .failedNoRes := by
  decide

theorem usage_ledger_reserved_only_transitions :
    usageLedgerFSM.states.all (fun fromS =>
      usageLedgerFSM.states.all (fun toS =>
        usageLedgerFSM.canTransition fromS toS ==
          (fromS == "reserved" &&
            (toS == "settled" || toS == "settled_uncancelable_unknown" || toS == "refunded")))) = true := by
  decide

def canRefundLedgerForEffectSpec (effectStatus : String) : Bool :=
  effectStatus != "confirmed" && effectStatus != "reconcile_required"

theorem peer_joint_refund_forbids_confirmed_or_reconcile :
    canRefundLedgerForEffectSpec "confirmed" = false ∧
    canRefundLedgerForEffectSpec "reconcile_required" = false ∧
    canRefundLedgerForEffectSpec "canceled_before_dispatch" = true ∧
    canRefundLedgerForEffectSpec "prepared" = true := by
  decide

/-! ## 7. Gate 2F Method-Level Go AST Wiring Manifest IR (#135) -/

structure AstWiringRule where
  file          : String
  method        : String
  requiredCall  : String := ""
  forbiddenCall : String := ""
  reason        : String
  deriving DecidableEq, Repr

/-- Single source of truth for Gate 2F per-(file, method) Go AST wiring rules (#134, #135).
    Emitted one-way to `ci/policy_wiring_rules.gen.json` by `lake exe leanrein-gen`. -/
def astMethodWiringRules : List AstWiringRule :=
  [ { file := "internal/store/ledger.go", method := "preparePeerDispatchTx"
      requiredCall := "policy.IsValidPeerConnectorSpec"
      reason := "Validate transport, trust zone and authentication before dispatch" }
  , { file := "internal/mcp/broker.go", method := "handleConsultPeer"
      requiredCall := "policy.CanConsultMCP"
      reason := "#221 Validate optional run and model before routing" }
  , { file := "internal/mcp/broker.go", method := "handleStartScheduledTask"
      requiredCall := "policy.CanScheduleMCP"
      reason := "#221 Validate schedule and bounded parameters before hashing" }
  , { file := "internal/mcp/broker.go", method := "handleCollectRunResult"
      requiredCall := "policy.CanCollectMCP"
      reason := "#221 Bind results to the authenticated member" }
  , { file := "internal/api/session_stream.go", method := "handleSessionStreamSSE"
      requiredCall := "policy.ResolveStreamResumeCursor"
      reason := "#223 Reject ambiguous stream cursors" }
  , { file := "internal/session/session.go", method := "CreateFrozenShare"
      requiredCall := "policy.ValidSnapshotEvent"
      reason := "#220 Enforce source membership and inclusive bound" }
  , { file := "internal/store/store.go", method := "BootstrapProject"
      requiredCall := "policy.CanMutateProjectOwner"
      reason := "#216 Check the previous membership before seeding a peer" }
  , { file := "internal/store/store.go", method := "BootstrapProject"
      requiredCall := "policy.CanBindAIPeerConnector"
      reason := "#216 Validate principal and membership facts in the write transaction" }
  , { file := "internal/store/store.go", method := "BootstrapProject"
      requiredCall := "policy.CanBindACPOwner"
      reason := "#216 Validate principal and membership facts in the write transaction" }
  , { file := "internal/store/store.go", method := "BootstrapProject"
      requiredCall := "policy.CanAssignProjectRole"
      reason := "#216 Validate principal and membership facts in the write transaction" }
  , { file := "internal/api/egress_outbox.go", method := "handleCreatePeerConnector"
      requiredCall := "policy.CanBindAIPeerConnector"
      reason := "#216 Validate principal and membership facts in the write transaction" }
  , { file := "internal/api/egress_outbox.go", method := "handleCreatePeerConnector"
      requiredCall := "policy.CanBindACPOwner"
      reason := "#216 Validate principal and membership facts in the write transaction" }
  , { file := "internal/api/egress_outbox.go", method := "handleCreatePeerConnector"
      requiredCall := "policy.CanAssignProjectRole"
      reason := "#216 Validate principal and membership facts in the write transaction" }
  , { file := "internal/store/ledger.go", method := "preparePeerDispatchTx"
      requiredCall := "policy.CanPreparePeerDispatchEgress"
      reason := "Check both project egress axes and ACP ownership before insertion" }
  , { file := "internal/run/control.go", method := "CancelRun"
      requiredCall := "policy.CanTransitionRunStatus"
      reason := "CancelRun must guard runs.status via policy.CanTransitionRunStatus" }
  , { file := "internal/run/control.go", method := "CancelRun"
      requiredCall := "policy.CanTransitionUsageState"
      reason := "#134 CancelRun must guard usage_ledger.state refund via policy.CanTransitionUsageState" }
  , { file := "internal/run/control.go", method := "CancelRun"
      requiredCall := "policy.CanRefundOnCancel"
      reason := "CancelRun must preserve in-flight reservations" }
  , { file := "internal/run/control.go", method := "SetTakeover"
      requiredCall := "policy.CanStepRunStatus"
      reason := "SetTakeover must preserve frozen states" }
  , { file := "internal/api/v120_routes.go", method := "handleCancelRun"
      requiredCall := "run.CancelRun"
      reason := "Cancellation goes through the core transaction" }
  , { file := "internal/api/sessions_runs.go", method := "setTakeover"
      requiredCall := "run.SetTakeover"
      reason := "Takeover goes through the core transaction" }
  , { file := "internal/api/v120_routes.go", method := "stepRunPersistent"
      requiredCall := "policy.CanStepRunStatus"
      reason := "stepRunPersistent must guard runs.status via policy.CanStepRunStatus" }
  , { file := "internal/store/approval.go", method := "DecideApprovalRejected"
      requiredCall := "policy.CanTransitionApprovalStatus"
      reason := "#135 DecideApprovalRejected must guard approvals.status via policy.CanTransitionApprovalStatus" }
  , { file := "internal/store/approval.go", method := "ApproveWithSessionToken"
      requiredCall := "policy.CanTransitionApprovalStatus"
      reason := "#135 ApproveWithSessionToken must guard approvals.status via policy.CanTransitionApprovalStatus" }
  , { file := "internal/store/approval.go", method := "ApproveWithDeviceProof"
      requiredCall := "policy.CanTransitionApprovalStatus"
      reason := "#135 ApproveWithDeviceProof must guard approvals.status via policy.CanTransitionApprovalStatus" }
  , { file := "internal/store/ledger_dispatch.go", method := "checkPeerUpdateTx"
      requiredCall := "policy.CanUpdatePeerDispatchEgress"
      reason := "Evaluate revocation and settlement against immutable effect bindings" }
  , { file := "internal/store/ledger.go", method := "MarkEffectDispatched"
      requiredCall := "checkPeerUpdateTx"
      reason := "Recheck peer egress when advancing a prepared effect" }
  , { file := "internal/store/ledger.go", method := "CompleteEffect"
      requiredCall := "policy.CanFinalizeEffect"
      reason := "CompleteEffect must guard external_effects.status via policy.CanFinalizeEffect" }
  , { file := "internal/store/ledger.go", method := "FinalizePeerDispatchAtomic"
      requiredCall := "policy.CanSettleUsage"
      reason := "#255 Preserve authorization and validate settlement against the original reservation" }
  , { file := "internal/store/ledger.go", method := "SettleReservation"
      requiredCall := "policy.CanSettleUsage"
      reason := "#255 Preserve authorization and validate settlement against the original reservation" }
  , { file := "internal/store/ledger_usage.go", method := "RecoverStaleRunsAndLeases"
      requiredCall := "policy.CanSettleUsage"
      reason := "#255 Preserve authorization and validate settlement against the original reservation" }
  , { file := "internal/store/ledger.go", method := "FinalizePeerDispatchAtomic"
      requiredCall := "policy.CanFinalizeEffect"
      reason := "FinalizePeerDispatchAtomic must guard external_effects.status via policy.CanFinalizeEffect" }
  , { file := "internal/store/ledger.go", method := "FinalizePeerDispatchAtomic"
      requiredCall := "policy.CanTransitionUsageState"
      reason := "#134 FinalizePeerDispatchAtomic must guard usage_ledger.state via policy.CanTransitionUsageState" }
  , { file := "internal/store/ledger.go", method := "FinalizePeerDispatchAtomic"
      requiredCall := "policy.CanRefundLedgerForEffect"
      reason := "#134 FinalizePeerDispatchAtomic must guard joint refund invariant via policy.CanRefundLedgerForEffect" }
  , { file := "internal/store/ledger.go", method := "SettleReservation"
      requiredCall := "policy.CanTransitionUsageState"
      reason := "#134 SettleReservation must guard usage_ledger.state via policy.CanTransitionUsageState" }
  , { file := "internal/store/ledger_dispatch.go", method := "PrepareReserveAndDispatchPeerAtomic"
      requiredCall := "policy.CanFinalizeEffect"
      reason := "PrepareReserveAndDispatchPeerAtomic must guard external_effects.status via policy.CanFinalizeEffect" }
  , { file := "internal/store/ledger_usage.go", method := "RecoverStaleRunsAndLeases"
      requiredCall := "policy.CanFinalizeEffect"
      reason := "RecoverStaleRunsAndLeases must guard external_effects.status via policy.CanFinalizeEffect" }
  , { file := "internal/store/ledger_usage.go", method := "RecoverStaleRunsAndLeases"
      requiredCall := "policy.CanTransitionUsageState"
      reason := "#134 RecoverStaleRunsAndLeases must guard usage_ledger.state via policy.CanTransitionUsageState" }
  , { file := "internal/run/collab.go", method := "ConsultPeer"
      requiredCall := "*.PrepareReserveAndDispatchPeerAtomic"
      reason := "#131 ConsultPeer must use single-Tx atomic prepare+reserve+dispatch" }
  , { file := "internal/run/collab.go", method := "ConsultPeer"
      forbiddenCall := "*.Reserve6Tier"
      reason := "#131 ConsultPeer must not split Reserve6Tier into a separate Tx" }
  , { file := "internal/run/collab.go", method := "ConsultPeer"
      forbiddenCall := "*.MarkEffectDispatched"
      reason := "#131 ConsultPeer must not split MarkEffectDispatched into a separate Tx" }
  , { file := "internal/api/collab_release.go", method := "handlePublishRelease"
      requiredCall := "policy.CanTransitionReleaseStage"
      reason := "#147 handlePublishRelease must guard release_ledgers.release_stage via policy.CanTransitionReleaseStage" }
  , { file := "internal/api/collab_release.go", method := "handleAdvanceChainHop"
      requiredCall := "policy.CanTransitionCollabChainStage"
      reason := "#147 handleAdvanceChainHop must guard collab_chains.stage via policy.CanTransitionCollabChainStage" }
  , { file := "internal/automation/scm_proxy.go", method := "CompleteMerge"
      requiredCall := "policy.CanTransitionMergeQueueStatus"
      reason := "#147 CompleteMerge must guard merge_queue.status via policy.CanTransitionMergeQueueStatus" }
  , { file := "internal/store/approval.go", method := "RevokeDevice"
      requiredCall := "policy.CanTransitionPairedDeviceStatus"
      reason := "#151 RevokeDevice must guard paired_devices.status via policy.CanTransitionPairedDeviceStatus" }
  , { file := "internal/store/approval.go", method := "IssueChallenge"
      requiredCall := "policy.IsPairedDeviceActive"
      reason := "#151 IssueChallenge must guard paired_devices.status via policy.IsPairedDeviceActive" }
  , { file := "internal/store/approval.go", method := "ApproveWithSessionToken"
      requiredCall := "policy.CanApproveWithSessionToken"
      reason := "#151 ApproveWithSessionToken must enforce high-risk/critical-scope session_token ban via policy.CanApproveWithSessionToken" }
  , { file := "internal/store/approval.go", method := "ApproveWithDeviceProof"
      requiredCall := "policy.IsPairedDeviceActive"
      reason := "#151 ApproveWithDeviceProof must guard paired_devices.status via policy.IsPairedDeviceActive" }
  , { file := "internal/store/approval.go", method := "ApproveWithDeviceProof"
      requiredCall := "policy.CanApproveWithDeviceKey"
      reason := "#151 ApproveWithDeviceProof must enforce high-risk/critical-scope device_key ban via policy.CanApproveWithDeviceKey" }
  , { file := "internal/store/approval.go", method := "ApproveWithDeviceProof"
      requiredCall := "policy.IsHardwareBiometricDeviceKind"
      reason := "#151 ApproveWithDeviceProof must verify hardware biometric device kind via policy.IsHardwareBiometricDeviceKind" }
  , { file := "internal/store/approval.go", method := "ApproveWithDeviceProof"
      requiredCall := "policy.CanDecideApprovalRole"
      reason := "#167 ApproveWithDeviceProof must enforce Lean SSOT role matrix via policy.CanDecideApprovalRole" }
  , { file := "internal/store/approval.go", method := "ApproveWithDeviceProof"
      requiredCall := "policy.CanAuthorizeApprovalInteractive"
      reason := "#167 ApproveWithDeviceProof must enforce Lean SSOT interactive assurance guard via policy.CanAuthorizeApprovalInteractive" }
  , { file := "internal/api/devices_approvals.go", method := "handleDelegatedApproval"
      requiredCall := "policy.CanAuthorizeApprovalDelegated"
      reason := "#167 handleDelegatedApproval must enforce Lean SSOT delegated policy guard via policy.CanAuthorizeApprovalDelegated" }
  , { file := "internal/store/ledger_usage.go", method := "RecoverStaleRunsAndLeases"
      requiredCall := "policy.CanContinueBoundedScan"
      reason := "#169 RecoverStaleRunsAndLeases cursor/slice scans must enforce Lean SSOT bounded scan guard" }
  , { file := "internal/store/ledger_usage.go", method := "ReconcileChainBalances"
      requiredCall := "policy.CanContinueProgressScan"
      reason := "#169 ReconcileChainBalances overflow-checked scan must enforce Lean SSOT progress scan guard" }
  , { file := "internal/store/ledger_usage.go", method := "ReconcileChainBalances"
      requiredCall := "policy.CanUseFinalizedTotal"
      reason := "#189 verify cursor exhaustion and arithmetic before correcting a chain" }
  , { file := "internal/store/session_index.go", method := "SessionIndex"
      requiredCall := "policy.CanContinueBoundedScan"
      reason := "#169 SessionIndex cursor scan must enforce Lean SSOT bounded scan guard" }
  , { file := "internal/run/loop.go", method := "CanCompareReplayFingerprints"
      requiredCall := "policy.CanCompareReplayRuns"
      reason := "#168 Replay comparison must enforce Lean SSOT config-fingerprint equality gate" }
  , { file := "internal/run/loop.go", method := "ClassifyReplayOutcome"
      requiredCall := "policy.ClassifyReplayDecision"
      reason := "#168 Replay decision classification must delegate to Lean SSOT ClassifyReplayDecision" }
  , { file := "internal/store/approval.go", method := "PairDevice"
      requiredCall := "policy.CanPairDevice"
      reason := "#171 PairDevice must enforce Lean SSOT human & non-wearable visual_diff guard via policy.CanPairDevice" }
  , { file := "internal/api/devices.go", method := "validatePlaybookConfig"
      requiredCall := "policy.CanConfigureOwnerPlaybook"
      reason := "#171 Playbook configuration check must enforce Lean SSOT guard via policy.CanConfigureOwnerPlaybook" }
  , { file := "internal/api/devices.go", method := "validateMergePolicyConfig"
      requiredCall := "policy.CanConfigureMergePolicy"
      reason := "#171 Merge policy configuration check must enforce Lean SSOT guard via policy.CanConfigureMergePolicy" }
  , { file := "internal/store/store.go", method := "BootstrapProject"
      requiredCall := "policy.CanAllowExternalSpaceEgress"
      reason := "#174 BootstrapProject external reviewer seeding must enforce Lean SSOT 2-axis egress guard" }
  , { file := "internal/api/egress_outbox.go", method := "handleAddSpaceMember"
      requiredCall := "policy.CanJoinSpaceMember"
      reason := "#174 handleAddSpaceMember must enforce Lean SSOT active membership, 2-axis egress, and workspace_worktree isolation" }
  , { file := "internal/store/chain_editor.go", method := "CheckInitialChainEditor"
      requiredCall := "policy.CanSetChainEditor"
      reason := "#179 Check role and model inside the chain creation transaction" }
  , { file := "internal/api/collab_release.go", method := "handleCreateChain"
      requiredCall := "store.CheckInitialChainEditor"
      reason := "#179 Validate the HTTP caller's editor before inserting the chain" }
  , { file := "internal/run/collab.go", method := "RunCrossFamilyReview"
      requiredCall := "store.CheckInitialChainEditor"
      reason := "#179 Validate the cross-family review editor in the same transaction" }
  , { file := "internal/store/chain_editor.go", method := "CheckReviewVerdict"
      requiredCall := "policy.CanSubmitReviewVerdict"
      reason := "#212 Validate the role, identity, family and findings together" }
  , { file := "internal/api/collab_release.go", method := "handleSubmitVerdict"
      requiredCall := "store.CheckReviewVerdict"
      reason := "#212 Validate API verdicts before insertion" }
  , { file := "internal/run/collab.go", method := "RunCrossFamilyReview"
      requiredCall := "store.CheckReviewVerdict"
      reason := "#212 Count only stored votes" }
  , { file := "internal/store/chain_editor.go", method := "CheckCollabRound"
      requiredCall := "policy.CanWriteCollabRound"
      reason := "#183 Use the generated rule with chain, connector and recorded family facts" }
  , { file := "internal/api/collab_release.go", method := "handleCreateCollabRound"
      requiredCall := "store.CheckCollabRound"
      reason := "#183 Check the submitted round in the insertion transaction" }
  , { file := "internal/run/collab.go", method := "RunCrossFamilyReview"
      requiredCall := "store.CheckCollabRound"
      reason := "#183 Check the review round before dispatching reviewers" }
  , { file := "internal/store/release_recheck.go", method := "RecordReleaseRecheck"
      requiredCall := "policy.ShouldYankRelease"
      reason := "#187 Verify both parent columns against the generated decision in the insert transaction" }
  , { file := "internal/store/release_recheck.go", method := "RecordReleaseRecheck"
      requiredCall := "policy.MatchesReleaseRecheck"
      reason := "#187 Roll back if a release stage or smoke result disagrees with the decision" }
  , { file := "internal/api/collab_release.go", method := "handleRecordReleaseRecheck"
      requiredCall := "store.RecordReleaseRecheck"
      reason := "#187 Apply the release recheck rule to API submissions" }
  , { file := "internal/automation/release_factory.go", method := "RecheckPublishedAssets"
      requiredCall := "store.RecordReleaseRecheck"
      reason := "#187 Apply the release recheck rule to automatically observed asset checks" }
  , { file := "internal/store/release_recheck.go", method := "CheckReceiptWrite"
      requiredCall := "policy.ReleaseReceiptsFrozen"
      reason := "#199 Check publication history in the same transaction as the receipt write" }
  , { file := "internal/api/collab_release.go", method := "handleAddReleaseReceipt"
      requiredCall := "store.CheckReceiptWrite"
      reason := "#199 Do not replace a published receipt or fill a gap after withdrawal" }
  , { file := "internal/api/collab_release.go", method := "handleMutateReleaseReceipt"
      requiredCall := "store.CheckReceiptWrite"
      reason := "#199 Reject changes even after a failed recheck withdraws the release" }
  , { file := "internal/automation/release_factory.go", method := "VerifyAndPublishFiveAssets"
      requiredCall := "store.CheckReceiptWrite"
      reason := "#199 Check the newly created ledger before uploading the five receipts" }
  ]

theorem release_yanked_absorbing_and_published_yank_only :
    releaseStagesFSM.states.all (fun toS =>
      !(releaseStagesFSM.canTransition "yanked" toS) &&
      (releaseStagesFSM.canTransition "published" toS == (toS == "yanked"))) = true := by
  decide

theorem merge_queue_terminals_absorbing :
    mergeQueueFSM.states.all (fun toS =>
      !(mergeQueueFSM.canTransition "merged" toS) &&
      !(mergeQueueFSM.canTransition "aborted" toS)) = true := by
  decide

theorem collab_chain_terminals_absorbing :
    collabChainsFSM.states.all (fun toS =>
      !(collabChainsFSM.canTransition "completed" toS) &&
      !(collabChainsFSM.canTransition "aborted" toS)) = true := by
  decide

theorem paired_devices_revoked_absorbing :
    pairedDevicesFSM.states.all (fun fromS =>
      pairedDevicesFSM.states.all (fun toS =>
        pairedDevicesFSM.canTransition fromS toS == (fromS == "active" && toS == "revoked"))) = true := by
  decide

theorem ast_wiring_covers_all_fsms :
    let reqs := astMethodWiringRules.map (·.requiredCall)
    reqs.contains "policy.CanTransitionRunStatus" = true ∧
    reqs.contains "policy.CanStepRunStatus" = true ∧
    reqs.contains "policy.CanTransitionApprovalStatus" = true ∧
    reqs.contains "policy.CanFinalizeEffect" = true ∧
    reqs.contains "policy.CanTransitionUsageState" = true ∧
    reqs.contains "policy.CanRefundLedgerForEffect" = true ∧
    reqs.contains "policy.CanTransitionReleaseStage" = true ∧
    reqs.contains "policy.CanTransitionMergeQueueStatus" = true ∧
    reqs.contains "policy.CanTransitionCollabChainStage" = true ∧
    reqs.contains "policy.CanTransitionPairedDeviceStatus" = true ∧
    reqs.contains "policy.IsPairedDeviceActive" = true ∧
    reqs.contains "policy.CanApproveWithSessionToken" = true ∧
    reqs.contains "policy.CanApproveWithDeviceKey" = true ∧
    reqs.contains "policy.IsHardwareBiometricDeviceKind" = true ∧
    reqs.contains "policy.CanDecideApprovalRole" = true ∧
    reqs.contains "policy.CanAuthorizeApprovalInteractive" = true ∧
    reqs.contains "policy.CanAuthorizeApprovalDelegated" = true ∧
    reqs.contains "policy.CanContinueBoundedScan" = true ∧
    reqs.contains "policy.CanContinueProgressScan" = true ∧
    reqs.contains "policy.CanCompareReplayRuns" = true ∧
    reqs.contains "policy.ClassifyReplayDecision" = true ∧
    reqs.contains "policy.CanPairDevice" = true ∧
    reqs.contains "policy.CanConfigureOwnerPlaybook" = true ∧
    reqs.contains "policy.CanConfigureMergePolicy" = true ∧
    reqs.contains "policy.CanAllowExternalSpaceEgress" = true ∧
    reqs.contains "policy.CanJoinSpaceMember" = true := by
  decide

end LeanRein.SSOTIr
