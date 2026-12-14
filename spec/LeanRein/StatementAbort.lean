import LeanRein.SSOTIr

/-! #198. Reference semantics for a two-row cascade. Only the transition
    relation is shared with the SQL generator. No SQL text is inspected. -/
namespace LeanRein.StatementAbort
open LeanRein.SSOTIr

structure State where
  outerStage : String
  innerStage : String
  earlier : Bool := false
  later : Bool := false
  deriving DecidableEq, Repr

inductive Conflict where
  | abortStatement
  | keepChanges
  | rollbackTransaction
  deriving DecidableEq, Repr

/-- The optional state is the open transaction after this statement.
    No open transaction means that only the previously committed rows survive. -/
structure Result where
  rejected : Bool
  pending : Option State
  deriving DecidableEq, Repr

def reject (action : Conflict) (before staged : State) : Result :=
  match action with
  | .abortStatement => ⟨true, some before⟩
  | .keepChanges => ⟨true, some staged⟩
  | .rollbackTransaction => ⟨true, none⟩

def cascade (action : Conflict) (before : State) (target : String) : Result :=
  if collabChainsFSM.canTransition before.outerStage target then
    let staged := { before with outerStage := target }
    if collabChainsFSM.canTransition before.innerStage target then
      ⟨false, some { staged with innerStage := target }⟩
    else reject action before staged
  else reject action before before

theorem rejected_restores_statement (before : State) (target : String)
    (outerOK : collabChainsFSM.canTransition before.outerStage target = true)
    (innerBlocked : collabChainsFSM.canTransition before.innerStage target = false) :
    cascade .abortStatement before target = ⟨true, some before⟩ := by
  simp [cascade, outerOK, innerBlocked, reject]

theorem allowed_writes_both (action : Conflict) (before : State) (target : String)
    (outerOK : collabChainsFSM.canTransition before.outerStage target = true)
    (innerOK : collabChainsFSM.canTransition before.innerStage target = true) :
    cascade action before target =
      ⟨false, some { before with outerStage := target, innerStage := target }⟩ := by
  simp [cascade, outerOK, innerOK]

/-- Insert another marker and commit only if the original transaction is open. -/
def finish (committed : State) (r : Result) : State × Bool :=
  match r.pending with
  | some s => ({ s with later := true }, true)
  | none => (committed, false)

theorem rejected_can_continue (committed before : State) (target : String)
    (outerOK : collabChainsFSM.canTransition before.outerStage target = true)
    (innerBlocked : collabChainsFSM.canTransition before.innerStage target = false) :
    finish committed (cascade .abortStatement before target) =
      ({ before with later := true }, true) := by
  rw [rejected_restores_statement before target outerOK innerBlocked]
  rfl

end LeanRein.StatementAbort
