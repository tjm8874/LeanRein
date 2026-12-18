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

/-- Multi-level fork lineage visibility: each ancestor entry `(ancId, bound)` holds
    the cumulative minimum `forked_at_event_id` along the path from child to `ancId` (#69). -/
def visibleInLineage (lineage : List (String × Nat)) (ev : SessionEvent) : Bool :=
  lineage.any fun (sid, bound) => (ev.sessionId == sid) && decide (ev.seq ≤ bound)

def forkLineage (childId : String) (forkMax : Nat) (parentLineage : List (String × Nat)) : List (String × Nat) :=
  (childId, 2 ^ 62) :: parentLineage.map fun (sid, bound) => (sid, Nat.min bound forkMax)

theorem multi_level_fork_preserves_ancestry
    (childId : String) (forkMax : Nat) (parentLineage : List (String × Nat)) (ev : SessionEvent)
    (hVis : visibleInLineage parentLineage ev = true) (hLe : ev.seq ≤ forkMax) :
    visibleInLineage (forkLineage childId forkMax parentLineage) ev = true := by
  unfold visibleInLineage forkLineage at *
  simp only [List.any_cons, List.any_map, Bool.or_eq_true, List.any_eq_true, Function.comp_apply,
    Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at *
  right
  rcases hVis with ⟨⟨sid, b⟩, hMem, hSid, hSeq⟩
  exact ⟨(sid, b), hMem, hSid, Nat.le_min.mpr ⟨hSeq, hLe⟩⟩

def snapshotRule {α} (both : α → α → α) (found sameProject source within : α) : α :=
  both found (both sameProject (both source within))

def validSnapshotEvent (target snap source : String) (limit : Nat) (event : Option SessionEvent) : Bool :=
  match event with
  | none => false
  | some e => snapshotRule (· && ·) true (target == snap && e.projectId == snap)
      (e.sessionId == source) (decide (e.seq ≤ limit))

theorem share_same_project_and_frozen (target snap source : String) (limit : Nat)
    (ev : Option SessionEvent) (h : validSnapshotEvent target snap source limit ev = true) :
    ∃ e, ev = some e ∧ target = snap ∧ e.projectId = snap ∧ e.sessionId = source ∧ e.seq ≤ limit := by
  cases ev <;> simp_all [validSnapshotEvent, snapshotRule, and_assoc]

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
