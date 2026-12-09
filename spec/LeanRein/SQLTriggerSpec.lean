/-
  LeanRein v1.3.0 — SQLTriggerSpec (#68)
  Formal Lean 4 verification of SQLite kernel BEFORE/AFTER TRIGGER `WHEN`/`RAISE(ABORT)`
  guard invariants synced against `db/schema.sql` via `ci/check_sql_triggers_lean.py`.
-/
import LeanRein.ApprovalAcl
import LeanRein.OracleKernel

namespace LeanRein.SQLTriggerSpec

open LeanRein.ApprovalAcl
open LeanRein.OracleKernel

def sqlTaintRank : TaintClass → Nat
  | .none       => 0
  | .repoPinned => 1
  | .external   => 2

/-- Mirrors `runs_taint_monotonic`: raises ABORT whenever `rank(NEW) < rank(OLD)`. -/
def runsTaintMonotonicAborts (oldT newT : TaintClass) : Bool :=
  decide (sqlTaintRank newT < sqlTaintRank oldT)

theorem sql_taint_trigger_forbids_downgrade :
    allTaints.all (fun oldT =>
      allTaints.all (fun newT =>
        if decide (sqlTaintRank newT < sqlTaintRank oldT) then
          runsTaintMonotonicAborts oldT newT
        else
          !runsTaintMonotonicAborts oldT newT)) = true := by
  decide

/-- Mirrors `external_effects_consume_approval`:
    - External-tainted `webhook_send`/`connector_write`/`channel_forward` MUST carry an `approval_id`.
    - Any `approval_id` MUST resolve to an approved, unexpired, matching-hash, matching-run, unconsumed approval. -/
def effectTriggerAborts (runExternal isExternalSend hasApproval validApproval : Bool) : Bool :=
  let triggers := hasApproval || (isExternalSend && runExternal)
  if !triggers then false
  else (!hasApproval) || (!validApproval)

theorem sql_effect_trigger_requires_valid_approval :
    allBools.all (fun runExt =>
      allBools.all (fun isSend =>
        allBools.all (fun hasAppr =>
          allBools.all (fun validAppr =>
            (if runExt && isSend && !hasAppr then effectTriggerAborts runExt isSend hasAppr validAppr else true) &&
            (if hasAppr && !validAppr then effectTriggerAborts runExt isSend hasAppr validAppr else true) &&
            (if hasAppr && validAppr then !effectTriggerAborts runExt isSend hasAppr validAppr else true))))) = true := by
  decide

end LeanRein.SQLTriggerSpec
