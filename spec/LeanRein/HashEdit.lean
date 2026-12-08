/-
  LeanRein v0.9.5 — HashEdit
  Hash-Anchored Edit (`LINE#HASH`) atomic preservation on stale anchor mismatch
  and worktree `step_snapshots` rewind restoration proofs.
-/

namespace LeanRein.HashEdit

structure AnchoredBuffer where
  lines  : List String
  hashes : List Nat
  deriving DecidableEq, Repr

structure EditHunk where
  lineIdx      : Nat
  expectedHash : Nat
  replacement  : String
  deriving DecidableEq, Repr

def applyAnchoredEdit (buf : AnchoredBuffer) (hunk : EditHunk) : (List String × Bool) :=
  match buf.hashes[hunk.lineIdx]? with
  | some actualHash =>
    if actualHash == hunk.expectedHash then
      (buf.lines.set hunk.lineIdx hunk.replacement, true)
    else
      (buf.lines, false)
  | none =>
    (buf.lines, false)

theorem atomic_preserve_on_mismatch (buf : AnchoredBuffer) (hunk : EditHunk)
    (hMismatch : buf.hashes[hunk.lineIdx]? ≠ some hunk.expectedHash) :
    applyAnchoredEdit buf hunk = (buf.lines, false) := by
  unfold applyAnchoredEdit
  cases hLookup : buf.hashes[hunk.lineIdx]? with
  | none => rfl
  | some actual =>
    have hNe : (actual == hunk.expectedHash) = false := by
      cases hEq : (actual == hunk.expectedHash) with
      | false => rfl
      | true =>
        have hVal : actual = hunk.expectedHash := of_decide_eq_true hEq
        subst hVal
        exact False.elim (hMismatch hLookup)
    simp [hNe]

structure StepSnapshot where
  stepSeq : Nat
  treeSha : String
  deriving DecidableEq, Repr

def findSnapshotTree : List StepSnapshot → Nat → Option String
  | [], _ => none
  | snap :: rest, targetSeq =>
    if snap.stepSeq == targetSeq then some snap.treeSha
    else findSnapshotTree rest targetSeq

def rewindWorktree (currentTree : String) (snaps : List StepSnapshot) (targetSeq : Nat) : String :=
  match findSnapshotTree snaps targetSeq with
  | some savedTree => savedTree
  | none           => currentTree

theorem rewind_restores_exact_tree (curTree : String) (snap : StepSnapshot) (rest : List StepSnapshot) :
    rewindWorktree curTree (snap :: rest) snap.stepSeq = snap.treeSha := by
  unfold rewindWorktree findSnapshotTree
  simp

end LeanRein.HashEdit
