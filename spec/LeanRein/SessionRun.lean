/-
  LeanRein v0.9.5 — SessionRun
  Session DAG fork point-in-time isolation, cross-space snapshot sharing bounds,
  GDPR tombstone irreversibility, and Outbox single-winner + revocation cancel proofs.
-/

namespace LeanRein.SessionRun

structure SessionEvent where
  projectId : String
  sessionId : String
  seq       : Nat
  payload   : String
  deriving DecidableEq, Repr

def visibleInFork (parentSessionId : String) (forkMaxSeq : Nat) (ev : SessionEvent) : Bool :=
  (ev.sessionId == parentSessionId) && decide (ev.seq ≤ forkMaxSeq)

theorem fork_point_in_time_isolated (parentId : String) (forkMaxSeq : Nat) (ev : SessionEvent)
    (hAfter : ev.seq > forkMaxSeq) :
    visibleInFork parentId forkMaxSeq ev = false := by
  unfold visibleInFork
  have hNotLe : ¬ ev.seq ≤ forkMaxSeq := Nat.not_le_of_gt hAfter
  have hd : decide (ev.seq ≤ forkMaxSeq) = false := decide_eq_false hNotLe
  simp [hd]

def validSnapshotEvent (targetSpaceProject snapProject : String) (snapMaxSeq : Nat) (ev : SessionEvent) : Bool :=
  (targetSpaceProject == snapProject) && (ev.projectId == snapProject) && decide (ev.seq ≤ snapMaxSeq)

theorem share_same_project_and_frozen (targetProj snapProj : String) (snapMaxSeq : Nat) (ev : SessionEvent)
    (hOk : validSnapshotEvent targetProj snapProj snapMaxSeq ev = true) :
    targetProj = snapProj ∧ ev.projectId = snapProj ∧ ev.seq ≤ snapMaxSeq := by
  unfold validSnapshotEvent at hOk
  simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hOk
  exact ⟨hOk.1.1, hOk.1.2, hOk.2⟩

inductive EventContent where
  | active     : String → EventContent
  | tombstoned : EventContent
  deriving DecidableEq, Repr

def redactToTombstone (_ : EventContent) : EventContent :=
  .tombstoned

def tryMutateContent (cur : EventContent) (proposed : EventContent) : EventContent :=
  match cur with
  | .tombstoned => .tombstoned
  | .active _   =>
    match proposed with
    | .tombstoned => .tombstoned
    | .active _   => cur -- append-only: active payload is immutable except redaction to tombstone

theorem tombstone_irreversible (proposed : EventContent) :
    tryMutateContent .tombstoned proposed = .tombstoned := rfl

inductive OutboxStatus where
  | queued
  | sending         : Nat → OutboxStatus
  | sent
  | failed
  | canceledRevoked
  deriving DecidableEq, Repr

def claimOutboxLease (st : OutboxStatus) (workerId : Nat) : Option OutboxStatus :=
  match st with
  | .queued => some (.sending workerId)
  | _       => none

def finalizeOutboxSend (st : OutboxStatus) (workerId : Nat)
    (connectorEnabled memberActive egressAllowed : Bool) : OutboxStatus :=
  match st with
  | .sending owner =>
    if owner == workerId then
      if connectorEnabled && memberActive && egressAllowed then .sent
      else .canceledRevoked
    else st
  | other => other

theorem outbox_single_winner_and_revoke_cancel (w1 w2 : Nat)
    (en mem eg : Bool) (hRevoked : !(en && mem && eg) = true) :
    (match claimOutboxLease .queued w1 with
     | some leased => claimOutboxLease leased w2
     | none        => some .failed) = none ∧
    finalizeOutboxSend (.sending w1) w1 en mem eg = .canceledRevoked := by
  constructor
  · rfl
  · unfold finalizeOutboxSend
    have hFalse : (en && mem && eg) = false := by
      cases h : (en && mem && eg)
      · rfl
      · simp [h] at hRevoked
    simp [hFalse]

structure ContextFile where
  name       : String
  underRoot  : Bool
  hasSymlink : Bool
  isRegular  : Bool
  deriving DecidableEq, Repr

def allowContextFile (forbidden : String → Bool) (f : ContextFile) : Bool :=
  f.underRoot && !f.hasSymlink && f.isRegular && !forbidden f.name

def buildPacket (forbidden : String → Bool) : List ContextFile → Option (List ContextFile)
  | [] => some []
  | f :: fs =>
    if allowContextFile forbidden f then
      match buildPacket forbidden fs with
      | some rest => some (f :: rest)
      | none      => none
    else none

theorem packet_files_confined (forbidden : String → Bool)
    (fs p : List ContextFile) (h : buildPacket forbidden fs = some p) :
    ∀ f ∈ fs, f.underRoot = true ∧ f.hasSymlink = false ∧ f.isRegular = true ∧ forbidden f.name = false := by
  induction fs generalizing p with
  | nil =>
    intro f hf
    cases hf
  | cons hd tl ih =>
    unfold buildPacket at h
    split at h
    · rename_i hAllow
      cases hRest : buildPacket forbidden tl with
      | none => simp [hRest] at h
      | some rest =>
        intro f hf
        cases hf with
        | head =>
          unfold allowContextFile at hAllow
          simp only [Bool.and_eq_true, Bool.not_eq_true'] at hAllow
          exact ⟨hAllow.1.1.1, hAllow.1.1.2, hAllow.1.2, hAllow.2⟩
        | tail _ hMem =>
          exact ih rest hRest f hMem
    · cases h

end LeanRein.SessionRun
