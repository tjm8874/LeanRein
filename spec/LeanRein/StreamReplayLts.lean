namespace LeanRein.StreamReplayLts

def maxId : Nat := 9223372036854775807

def resumeGuard {α} (both : α → α → α) (queryOK headerOK consistent : α) : α :=
  both queryOK (both headerOK consistent)

def parseId (s : String) : Option Nat := do
  guard (!s.isEmpty && s.length ≤ 19 && s.toList.all Char.isDigit)
  let n ← s.toNat?
  guard (n ≤ maxId)
  return n

def resolveStreamResumeCursor (query header : Option String) : Option Nat := do
  let q ← parseId (query.getD "0")
  let h ← parseId (header.getD "0")
  guard (resumeGuard (· && ·) true true (query.isNone || header.isNone || q == h))
  return if query.isSome then q else h

theorem conflict_rejected (q h : String) (a b : Nat) (hq : parseId q = some a)
    (hh : parseId h = some b) (hne : a ≠ b) :
    resolveStreamResumeCursor (some q) (some h) = none := by
  simp [resolveStreamResumeCursor, hq, hh, resumeGuard, hne, guard]

structure Frame where
  eventId : Nat
  deleted : Bool
  inherited : Bool

def step (cutoff : Option Nat) (dead : List Nat) (k : Nat) (e : Frame) : Option Nat :=
  if k < e.eventId && e.eventId ≤ maxId && !e.deleted && !dead.contains e.eventId &&
      (!e.inherited || cutoff.any (e.eventId ≤ ·)) then some e.eventId else none

def validateSseReplayTrace (k : Nat) (cutoff : Option Nat) (dead : List Nat)
    (events : List Frame) (watermark : Nat) : Bool :=
  k ≤ maxId && events.foldlM (step cutoff dead) k == some watermark

theorem accepted_step (c : Option Nat) (d : List Nat) (k w : Nat) (e : Frame)
    (h : step c d k e = some w) :
    k < w ∧ w = e.eventId ∧ e.deleted = false ∧ w ∉ d ∧
      (e.inherited = true → ∃ cap, c = some cap ∧ w ≤ cap) := by
  unfold step at h
  split at h
  · rename_i ok
    simp at h
    subst w
    cases c <;> cases e <;> simp_all <;> grind
  · contradiction

theorem empty_sync (k w : Nat) (c : Option Nat) (d : List Nat)
    (ok : validateSseReplayTrace k c d [] w = true) : w = k := by
  simp [validateSseReplayTrace] at ok
  exact ok.2.symm
end LeanRein.StreamReplayLts
