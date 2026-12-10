import LeanRein.ApprovalAcl
import LeanRein.AgentLoop
import LeanRein.BudgetLedger
import LeanRein.SessionRun
import LeanRein.SQLTriggerSpec
import LeanRein.SSOTIr
import LeanRein.StatefulConformance
import LeanRein.RelationalSqlSpec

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

private def jointToWire : LeanRein.SSOTIr.PeerDispatchJointState → String
  | .none               => "none"
  | .failedNoRes        => "failed_no_res"
  | .dispatchedReserved => "dispatched_reserved"
  | .confirmedSettled   => "confirmed_settled"
  | .unknownSettled     => "unknown_settled"
  | .preSendRefunded    => "pre_send_refunded"
  | .reconciledUnknown  => "reconciled_unknown"

private def parseTraceEvent (tok : String) : Option LeanRein.StatefulConformance.TraceEvent :=
  match tok.splitOn ":" with
  | ["dispatch", amtStr] => amtStr.toNat?.map .dispatchAtomic
  | ["downgrade"]        => some .downgradeEgress
  | ["restore"]          => some .restoreEgress
  | ["confirm", actStr]  => actStr.toNat?.map .confirmSettle
  | ["unknown"]          => some .unknownSettle
  | ["presend_fail"]     => some .preSendFail
  | ["crash_recover"]    => some .crashAndRecoverExpired
  | _                    => none

private def evalTraceLine (line : String) : String :=
  -- Input line format: `<cap>|<ev1>,<ev2>,...`
  -- Output line format: `ok|<ok1>,<ok2>,...|res=<r>|set=<st>|ref=<rf>|com=<c>|joint=<j>|eg=<0|1>`
  match line.splitOn "|" with
  | [capStr, evsStr] =>
    match capStr.toNat? with
    | some cap =>
      let initSt := LeanRein.StatefulConformance.initTraceState cap true
      let toks := if evsStr.isEmpty then [] else evsStr.splitOn ","
      let (finalSt, oks) := toks.foldl (fun (st, acc) tok =>
        match parseTraceEvent tok with
        | some ev =>
          let (nxt, ok) := LeanRein.StatefulConformance.traceStep st ev
          (nxt, acc ++ [if ok then "1" else "0"])
        | none => (st, acc ++ ["ERR"])
      ) (initSt, [])
      s!"ok|{String.intercalate "," oks}|{finalSt.reserved}|{finalSt.settled}|{finalSt.refunded}|{finalSt.committedTotal}|{jointToWire finalSt.joint}|{if finalSt.egressAllowed then 1 else 0}"
    | none => "err|bad_cap"
  | _ => "err|bad_format"

private def evalRelForkLine (line : String) : String :=
  -- Input: `<leafSid>|<s1:parent:forkSeq,...>|<e1:sid:taint,...>`
  match line.splitOn "|" with
  | [leaf, sStr, eStr] =>
    let sessions : List LeanRein.RelationalSqlSpec.SessionRow :=
      (if sStr.isEmpty then [] else sStr.splitOn ",").filterMap (fun row =>
        match row.splitOn ":" with
        | [sid, pid, fseq] =>
          some { id := sid
               , parentSessionId := if pid.isEmpty then none else some pid
               , forkedAtEventId := fseq.toNat? }
        | _ => none)
    let events : List LeanRein.RelationalSqlSpec.EventRow :=
      (if eStr.isEmpty then [] else eStr.splitOn ",").filterMap (fun row =>
        match row.splitOn ":" with
        | [eid, sid, tc] =>
          eid.toNat?.map (fun n => { eventId := n, sessionId := sid, taintClass := tc })
        | _ => none)
    -- (#137) For valid acyclic same-project session graphs, `sessions.length` is an exact
    -- upper bound on ancestor chain depth (no arbitrary 32-step truncation). Cycle safety
    -- and same-project isolation are enforced separately by `sessionAncestryCTE` in SQLite.
    toString (LeanRein.RelationalSqlSpec.sqlForkTaintQuery sessions events leaf sessions.length)
  | _ => "err"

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
  | ["trace-batch"] =>
    let stdin ← IO.getStdin
    let raw ← stdin.readToEnd
    for ln in raw.splitOn "\n" do
      let t := ln.trimAscii.toString
      if !t.isEmpty then
        IO.println (evalTraceLine t)
    return 0
  | ["rel-fork-batch"] =>
    let stdin ← IO.getStdin
    let raw ← stdin.readToEnd
    for ln in raw.splitOn "\n" do
      let t := ln.trimAscii.toString
      if !t.isEmpty then
        IO.println (evalRelForkLine t)
    return 0
  | _ =>
    IO.eprintln "usage: leanrein-oracle <fork-taint|effect-abort|compact-pending|fsm-transition|is-external-target|step-stall|trace-batch|rel-fork-batch> ..."
    return 2

end LeanRein.OracleCli

def main (args : List String) : IO UInt32 :=
  LeanRein.OracleCli.main args
