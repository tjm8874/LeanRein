import LeanRein.ApprovalAcl
import LeanRein.AgentLoop
import LeanRein.BudgetLedger
import LeanRein.SessionRun
import LeanRein.SQLTriggerSpec
import LeanRein.SSOTIr

/-!
# LeanRein Executable Oracle CLI (Gate 1G Layer 4 / #91)

Exposes Lean 4's executable specifications as a deterministic CLI (`lake exe leanrein-oracle`)
for differential testing against the live Go + SQLite runtime (recursive fork taint CTEs,
trigger predicates, and compaction pending-approval ordering).
-/

namespace LeanRein.OracleCli

/-- Compute maximum visible taint along a linear fork chain of depth `d`
    where the root session has taint `rootTaint` and children have `none` (0).
    For any finite depth `d`, the root taint propagates to the leaf. -/
def forkChainTaint (depth : Nat) (rootTaint : Nat) : Nat :=
  let rec go (remaining : Nat) (acc : Nat) : Nat :=
    match remaining with
    | 0 => acc
    | n + 1 => go n (max acc 0)
  go depth (min rootTaint 2)

/-- Deterministic compaction pending-approval slice: sort by `(idle_expires_at, id)`
    and take at most 20 items (#90). -/
def compactPendingIds (items : List (Nat × String)) : List String :=
  let sorted := items.mergeSort (fun a b =>
    if a.1 != b.1 then a.1 < b.1 else a.2 <= b.2)
  (sorted.take 20).map Prod.snd

def main (args : List String) : IO UInt32 := do
  match args with
  | ["fork-taint", depthStr, rootTaintStr] =>
    match depthStr.toNat?, rootTaintStr.toNat? with
    | some d, some rt =>
      IO.println (toString (forkChainTaint d rt))
      return 0
    | _, _ =>
      IO.eprintln "usage: leanrein-oracle fork-taint <depth> <rootTaint:0|1|2>"
      return 2
  | ["effect-abort", isExtTaint, isExtTarget, hasAppr, statusAppr, hashOk, runMatch] =>
    let b := fun s => s == "1" || s == "true"
    let abort :=
      b isExtTaint && b isExtTarget &&
      !(b hasAppr && b statusAppr && b hashOk && b runMatch)
    IO.println (if abort then "abort" else "allow")
    return 0
  | ["compact-pending", countStr] =>
    match countStr.toNat? with
    | some n =>
      let items := (List.range n).map (fun i => (1000 + i, s!"appr-{i}"))
      let out := compactPendingIds items
      IO.println (String.intercalate "," out)
      return 0
    | none =>
      IO.eprintln "usage: leanrein-oracle compact-pending <count>"
      return 2
  | ["fsm-transition", machine, fromS, toS] =>
    let m? := LeanRein.SSOTIr.allStateMachines.find? (fun m => m.name == machine)
    match m? with
    | some m =>
      IO.println (if m.canTransition fromS toS then "allow" else "deny")
      return 0
    | none =>
      IO.eprintln s!"unknown FSM machine: {machine}"
      return 2
  | ["is-external-target", tk] =>
    IO.println (if LeanRein.SSOTIr.isExternalApprovalTargetKind tk then "external" else "internal")
    return 0
  | ["step-stall", warnedStr, stallStepsStr, treeCycledStr] =>
    match stallStepsStr.toNat? with
    | some swp =>
      let b := fun s => s == "1" || s == "true"
      let cfg : LeanRein.AgentLoop.LoopConfig :=
        { maxTurns := 24, maxToolCalls := 64 }
      let st : LeanRein.AgentLoop.LoopState :=
        { turnsUsed := swp, toolCallsUsed := 0, consecutiveSameCall := 0, windowSameCall := 0
        , stepsWithoutProgress := swp, treeCycleDetected := false, warnedOnce := b warnedStr
        , humanTakeover := false, stop := .running }
      let obs : LeanRein.AgentLoop.StepObs :=
        { modelCompleted := false, newToolCalls := 0, sameAsPrevCall := false, windowMatches := 0
        , madeProgress := false, treeCycled := b treeCycledStr, needsApproval := false, budgetOk := true }
      let nxt := LeanRein.AgentLoop.stepTransition cfg st obs
      let stopStr := match nxt.stop with
        | .running => "running"
        | .loopDetected => "loop_detected"
        | .completed => "completed"
        | _ => "other"
      IO.println s!"{stopStr},{if nxt.warnedOnce then 1 else 0},{nxt.stepsWithoutProgress}"
      return 0
    | none =>
      IO.eprintln "usage: leanrein-oracle step-stall <warned:0|1> <stepsWithoutProgress> <treeCycled:0|1>"
      return 2
  | _ =>
    IO.eprintln "usage: leanrein-oracle <fork-taint|effect-abort|compact-pending|fsm-transition|is-external-target|step-stall> ..."
    return 2

end LeanRein.OracleCli

def main (args : List String) : IO UInt32 :=
  LeanRein.OracleCli.main args
