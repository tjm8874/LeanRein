/-
  Client contract, v1.17.1. This is an executable design, not a claim that a
  terminal, browser, worker or HTTP handler already enforces all these rules.
-/
import LeanRein.Constants
import LeanRein.ApprovalAcl

namespace LeanRein.ClientSurface

open LeanRein.SSOTIr LeanRein.ApprovalAcl

inductive Mode where
  | ask | plan | act
  deriving Repr, DecidableEq

/-- Restrictions on task effects. Explicit controls such as cancel are separate.
    A core grant includes project, principal, budget, containment and egress. -/
def mayRequest (mode : Mode) (effect : SideEffectClass) (coreGrant : Bool) : Bool :=
  coreGrant && (mode == .act || effect == .read)

theorem read_only_ceiling (m : Mode) (e : SideEffectClass) (g : Bool)
    (h : mayRequest m e g = true) :
    g = true ∧ (m = .act ∨ e = .read) := by
  simpa [mayRequest] using h

/-- The UI can narrow a core decision. It cannot mint a grant.
    Binding is to the current project, run, pending request and reviewed digest. -/
structure Binding where
  project : String
  run : String
  approval : String
  digest : String
  deriving DecidableEq, Repr

def offerApproval (current shown : Binding) (coreGrant : Bool) (scope : ActionScope)
    (risk : Nat) (proof : AssuranceLevel) (fresh visual : Bool) : Bool :=
  coreGrant && decide (current = shown) && !current.digest.isEmpty &&
    validHighRiskApproval scope (max risk (actionFloorBps scope)) proof fresh visual

theorem approval_bound (current shown : Binding) (g : Bool) (s : ActionScope)
    (risk : Nat) (a : AssuranceLevel) (fresh visual : Bool)
    (h : offerApproval current shown g s risk a fresh visual = true) :
    g = true ∧ current = shown ∧ current.digest ≠ "" := by
  simp [offerApproval] at h
  exact ⟨h.1.1.1, h.1.1.2, h.1.2⟩

theorem override_requires_review (current shown : Binding) (g : Bool) (risk : Nat)
    (a : AssuranceLevel) (fresh visual : Bool)
    (h : offerApproval current shown g .trustCoreOverride risk a fresh visual = true) :
    a = .hardwareBiometricVisualDiff ∧ fresh = true ∧ visual = true := by
  simp [offerApproval, validHighRiskApproval] at h
  exact ⟨h.2.1.1.1, h.2.1.2, h.2.1.1.2⟩

/-- Incoming data may be stale. Only a fresh read for the same run can finish a
    waiting client. 'accepted' also covers replay of the original HTTP 202. -/
inductive Observation where
  | accepted | disconnected | snapshot (project run status : String)
  deriving Repr, DecidableEq

def finish (project run : String) : Observation → Option Nat
  | .snapshot p r status =>
    if p != project || r != run || !runsFSM.isTerminal status then none
    else if status == "completed" then some 0
    else if status == "cancelled" then some 130 else some 1
  | _ => none

theorem success_is_confirmed (p r : String) (o : Observation)
    (h : finish p r o = some 0) : o = .snapshot p r "completed" := by
  cases o with
  | accepted | disconnected => contradiction
  | snapshot x y s =>
    rw [finish] at h
    split at h
    · contradiction
    · rename_i ok
      simp at ok
      split at h
      · rename_i hs
        simp_all
      · split at h <;> contradiction

/-- A stale cancel button cannot replace a terminal outcome. -/
def afterCancel (status : String) : String :=
  if runsFSM.canTransition status "cancelled" then "cancelled" else status

theorem cancel_preserves_terminal :
    runsFSM.terminalStates.all (fun s => afterCancel s == s) = true := by decide

/-- Cursor for a single authorized session, after applying the visible batch.
    Event IDs are global; a gap between visible IDs need not mean data loss. -/
def applyBatch (cursor : Nat) (ids : List Nat) : Nat :=
  ids.foldl Nat.max cursor

theorem cursor_never_regresses (k : Nat) (ids : List Nat) : k ≤ applyBatch k ids := by
  induction ids generalizing k with
  | nil => exact Nat.le_refl k
  | cons head rest ih => exact Nat.le_trans (Nat.le_max_left k head) (ih (max k head))

theorem replay_is_idempotent (k : Nat) (ids : List Nat) :
    applyBatch (applyBatch k ids) ids = applyBatch k ids := by
  have fixed (a b : Nat) (xs : List Nat) (bound : applyBatch a xs ≤ b) :
      applyBatch b xs = b := by
    induction xs generalizing a b with
    | nil => rfl
    | cons x ys ih =>
      change applyBatch (max a x) ys ≤ b at bound
      have hx := Nat.le_trans (Nat.le_max_right a x)
        (Nat.le_trans (cursor_never_regresses (max a x) ys) bound)
      change applyBatch (max b x) ys = b
      rw [Nat.max_eq_left hx]
      exact ih _ _ bound
  exact fixed k _ ids (Nat.le_refl _)

-- Positive witnesses guard against replacing all permissions with a denial.
example : mayRequest .plan .read true ∧ mayRequest .act .writeLocal true := by decide
example : finish "p" "r" (.snapshot "p" "r" "completed") = some 0 := by decide
example : offerApproval ⟨"p","r","a","sha"⟩ ⟨"p","r","a","sha"⟩ true
    .trustCoreOverride 0 .hardwareBiometricVisualDiff true true = true := by decide

/-- CLI and GUI names are target vocabulary. None means no corresponding API yet.
    The operation identifier names the public primitive, not a complete workflow. -/
structure Entry where
  cli : String
  gui : String
  operation : Option String
  deriving Repr

def entries : List Entry :=
  [ ⟨"status", "接続先・稼働状態", some "getStatus"⟩
  , ⟨"usage", "使用額・予約額・残額", some "getUsage"⟩
  , ⟨"sessions", "会話一覧", some "listSessions"⟩
  , ⟨"resume", "会話履歴を開く", some "getSessionEvents"⟩
  , ⟨"fork", "指定時点から分岐", some "forkSession"⟩
  , ⟨"search", "履歴検索", some "searchTrigram"⟩
  , ⟨"submit", "依頼を登録", some "createRun"⟩
  , ⟨"run show", "実行状態を確認", some "getRun"⟩
  , ⟨"events", "保存済みイベントを再生", some "streamSessionSSE"⟩
  , ⟨"trace", "実行記録", some "getRunTrace"⟩
  , ⟨"takeover", "操作権を取得", some "takeoverRun"⟩
  , ⟨"return-control", "操作権を返却", some "returnRunControl"⟩
  , ⟨"cancel", "実行を中止", some "cancelRun"⟩
  , ⟨"approvals", "承認一覧", some "listApprovals"⟩
  , ⟨"challenge", "署名要求を取得", some "issueApprovalChallenge"⟩
  , ⟨"approve", "承認", some "decideApproval"⟩
  , ⟨"reject", "拒否", some "decideApproval"⟩
  , ⟨"diff", "変更差分を確認", some "readHashRange"⟩
  , ⟨"snapshot", "復元点を記録", some "recordStepSnapshot"⟩
  , ⟨"rewind", "作業ツリーを復元", some "rewindRunToStep"⟩
  , ⟨"chat", "対話とツール実行を継続", some "mcpStreamableHTTP"⟩ ]

def entryRows : String :=
  String.intercalate "\n" (entries.map fun e =>
    e.cli ++ "\t" ++ e.gui ++ "\t" ++ e.operation.getD "-")

def stateRows : String :=
  String.intercalate "\n" (runsFSM.states.map fun s =>
    let exitCode := (finish "p" "r" (.snapshot "p" "r" s)).map toString
    s ++ "\t" ++ afterCancel s ++ "\t" ++ exitCode.getD "-")

end LeanRein.ClientSurface
