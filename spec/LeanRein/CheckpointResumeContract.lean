import LeanRein.RelationalSqlSpec

namespace LeanRein.CheckpointResumeContract

-- For parked runs the pending approval ID identifies a particular stop.
-- A successful resume consumes that stop before another step can commit.
structure Checkpoint where
  pending : Option String
  committed : Nat
  deriving DecidableEq

def resume (c : Checkpoint) (id : String) (approved : Bool) : Checkpoint :=
  if approved && !id.isEmpty && c.pending == some id then
    ⟨none, c.committed + 1⟩
  else c

theorem once (c : Checkpoint) (id : String) (approved : Bool) :
    resume (resume c id approved) id approved = resume c id approved := by
  unfold resume
  split <;> simp_all

theorem stale (c : Checkpoint) (id : String) (h : c.pending ≠ some id) :
    resume c id true = c := by
  simp [resume, h]

def traces := ["old","current"].flatMap fun id =>
  [false,true].map fun approved =>
    let c := resume ⟨some "current",0⟩ id approved
    s!"{id}|{approved}|{c.committed}|{(resume c id approved).committed}"

-- A row contributes once for EXISTS, once per matching tuple for a join.
-- Both reservations have the same amount, so SUM(DISTINCT amount) is wrong too.
def bagVectors := (List.range 4).flatMap fun a =>
  (List.range 4).map fun b =>
    let counts := [a,b]
    let once := (counts.filter (· > 0)).length * 5
    let joined := counts.sum * 5
    s!"{a}|{b}|{once}|{joined}"

end LeanRein.CheckpointResumeContract
