import LeanRein.WebPilot
import Lean.Data.Json
import LeanRein.ApprovalAcl
import LeanRein.AgentLoop
import LeanRein.BudgetLedger
import LeanRein.SessionRun
import LeanRein.SQLTriggerSpec
import LeanRein.LoopGuards
import LeanRein.ReplayAudit
import LeanRein.SSOTIr
import LeanRein.Isolation
import LeanRein.StatefulConformance
import LeanRein.RelationalSqlSpec
import LeanRein.HoldLifecycleSpec
import LeanRein.ViewSerializabilitySpec
import LeanRein.CheckpointResumeContract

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

private def evalItfTraceLine (line : String) : Except String String := do
  -- (#145) Quint-compatible ITF JSON trace emitter for direct Go Store DST replay.
  -- Input: `<cap>|<ev1>,<ev2>,...`
  match line.splitOn "|" with
  | [capStr, evsStr] =>
    match capStr.toNat? with
    | some cap =>
      let initSt := LeanRein.StatefulConformance.initTraceState cap true
      let toks := if evsStr.isEmpty then [] else evsStr.splitOn ","
      let initObj : Lean.Json := Lean.Json.mkObj
        [ ("#meta", Lean.Json.mkObj [("index", Lean.Json.num 0)])
        , ("action", Lean.Json.str "init")
        , ("ok", Lean.Json.bool true)
        , ("reserved", Lean.Json.num initSt.reserved)
        , ("settled", Lean.Json.num initSt.settled)
        , ("refunded", Lean.Json.num initSt.refunded)
        , ("committed", Lean.Json.num initSt.committedTotal)
        , ("joint", Lean.Json.str (jointToWire initSt.joint))
        , ("egress_allowed", Lean.Json.bool initSt.egressAllowed)
        ]
      let mut st := initSt
      let mut states : Array Lean.Json := #[initObj]
      let mut idx : Nat := 1
      for tok in toks do
        match parseTraceEvent tok with
        | some ev =>
          let (nxt, ok) := LeanRein.StatefulConformance.traceStep st ev
          st := nxt
          states := states.push (Lean.Json.mkObj
            [ ("#meta", Lean.Json.mkObj [("index", Lean.Json.num idx)])
            , ("action", Lean.Json.str tok)
            , ("ok", Lean.Json.bool ok)
            , ("reserved", Lean.Json.num st.reserved)
            , ("settled", Lean.Json.num st.settled)
            , ("refunded", Lean.Json.num st.refunded)
            , ("committed", Lean.Json.num st.committedTotal)
            , ("joint", Lean.Json.str (jointToWire st.joint))
            , ("egress_allowed", Lean.Json.bool st.egressAllowed)
            ])
          idx := idx + 1
        | none =>
          throw s!"unknown trace event token: {tok}"
      let doc := Lean.Json.mkObj
        [ ("#meta", Lean.Json.mkObj
            [ ("format", Lean.Json.str "ITF")
            , ("source", Lean.Json.str "LeanRein.StatefulConformance")
            , ("cap", Lean.Json.num cap)
            ])
        , ("states", Lean.Json.arr states)
        ]
      return doc.compress
    | none => throw s!"invalid cap: {capStr}"
  | _ => throw s!"invalid trace line format: {line}"

private def parseSessionJson (j : Lean.Json) : Except String LeanRein.RelationalSqlSpec.SessionRow := do
  let arr ← j.getArr?
  if h : arr.size = 3 then
    let sid ← arr[0].getStr?
    let pid ← match arr[1] with
      | .null => pure none
      | .str s => pure (some s)
      | _ => throw "session parent_session_id must be string or null"
    let fseq ← match arr[2] with
      | .null => pure none
      | .num n =>
        if n.exponent == 0 && n.mantissa >= 0 then
          pure (some n.mantissa.toNat)
        else
          throw "session forked_at_event_id must be non-negative integer"
      | _ => throw "session forked_at_event_id must be integer or null"
    return { id := sid, parentSessionId := pid, forkedAtEventId := fseq }
  else
    throw s!"session tuple must have 3 elements, got {arr.size}"

private def parseEventJson (j : Lean.Json) : Except String LeanRein.RelationalSqlSpec.EventRow := do
  let arr ← j.getArr?
  if h : arr.size = 3 then
    let eid ← arr[0].getNat?
    let sid ← arr[1].getStr?
    let tc ← arr[2].getStr?
    return { eventId := eid, sessionId := sid, taintClass := tc }
  else
    throw s!"event tuple must have 3 elements, got {arr.size}"

private def evalRelForkLine (line : String) (showAncestors : Bool) : Except String String := do
  -- (#140) Reversible JSON per line so session IDs containing `,`, `:`, or `|` are preserved losslessly:
  -- {"leaf":"<sid>","sessions":[["<sid>","<parent|null>",<forkSeq|null>],...],"events":[[<eid>,"<sid>","<taint>"],...]}
  let root ← Lean.Json.parse line
  let leaf ← root.getObjValAs? String "leaf"
  let sArr ← (← root.getObjVal? "sessions").getArr?
  let eArr ← (← root.getObjVal? "events").getArr?
  let sessions ← sArr.toList.mapM parseSessionJson
  let events ← eArr.toList.mapM parseEventJson
  -- (#137) For valid acyclic same-project session graphs, `sessions.length` is an exact
  -- upper bound on ancestor chain depth (no arbitrary 32-step truncation). Cycle safety
  -- and same-project isolation are enforced separately by `sessionAncestryCTE` in SQLite.
  if showAncestors then
    let rows := LeanRein.RelationalSqlSpec.ancClosure sessions leaf sessions.length
    return (Lean.toJson (rows.map fun a => (a.sid, a.maxSeq))).compress
  return toString (LeanRein.RelationalSqlSpec.sqlForkTaintQuery sessions events leaf sessions.length)

private def checkBoundary (mode line : String) : Except String String := do
  let j ← Lean.Json.parse line
  let str := fun k => j.getObjValAs? String k
  let num := fun k => j.getObjValAs? Nat k
  let flag := fun k => j.getObjValAs? Bool k
  match mode with
  | "snapshot-batch" =>
    let e := SessionRun.SessionEvent.mk (← str "project") (← str "session") (← num "id") ""
    let event := if ← flag "found" then some e else none
    return toString (SessionRun.validSnapshotEvent (← str "target") (← str "snap")
      (← str "source") (← num "limit") event)
  | "mcp-batch" =>
    match ← str "kind" with
    | "consult" => return toString (McpBoundary.consult (← str "peer") (← str "model")
        (← str "run") (← j.getObjValAs? Int "tokens"))
    | "schedule" => return toString (McpBoundary.schedule (← str "automation") (← str "slot")
        (← num "depth") (← num "bytes") (← flag "encoded"))
    | "collect" => return toString (McpBoundary.collect (← str "caller") (← str "auth")
        (← str "project") (← str "billing") (← flag "active"))
    | _ => throw "unknown MCP operation"
  | "stream-trace-batch" =>
    let q ← j.getObjValAs? (Option String) "query"
    let h ← j.getObjValAs? (Option String) "header"
    let some k := StreamReplayLts.resolveStreamResumeCursor q h | return "REJECT"
    let frames ← (← (← j.getObjVal? "events").getArr?).toList.mapM fun f => do
      return StreamReplayLts.Frame.mk (← f.getObjValAs? Nat "id")
        (← f.getObjValAs? Bool "deleted") (← f.getObjValAs? Bool "inherited")
    let ok := StreamReplayLts.validateSseReplayTrace k (← j.getObjValAs? (Option Nat) "cutoff")
      (← j.getObjValAs? (List Nat) "dead") frames (← num "watermark")
    return if ok then "ACCEPT" else "REJECT"
  | _ => throw "unknown batch"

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
  | ["signing-boundary", now, idle, hard, challenge] =>
    match now.toNat?, idle.toNat?, hard.toNat?, challenge.toNat? with
    | some n, some i, some h, some c =>
      IO.println (LeanRein.SSOTIr.maySignAt n i h c)
      return 0
    | _, _, _, _ => return 2
  | ["web-table"] =>
    for i in [:32] do
      let b := fun (n : Nat) => i.testBit n
      let l := LeanRein.WebPilot.login (b 0) (b 1)
      let p := LeanRein.WebPilot.paidAfter (b 0) (b 1) (b 2) (b 3)
      let a := LeanRein.WebPilot.access (b 0) (b 1) (b 2) (b 3) (b 4)
      IO.println s!"{l} {p} {a}"
    return 0
  | ["stream-trace-batch"] | ["snapshot-batch"] | ["mcp-batch"] =>
    let stdin ← IO.getStdin
    for line in (← stdin.readToEnd).splitOn "\n" do
      if !line.isEmpty then
        match checkBoundary args.head! line with
        | .ok result => IO.println result
        | .error msg => IO.eprintln msg; return 2
    return 0
  | ["governance-table"] =>
    for i in [:16] do
      let b := fun (n : Nat) => i.testBit n
      let cells := [LeanRein.SSOTIr.bindPeer (LeanRein.SSOTIr.peerBool id) (b 0) (b 1) (b 2) (b 3),
                    LeanRein.SSOTIr.bindACP (LeanRein.SSOTIr.peerBool id) (b 0) (b 1),
                    LeanRein.SSOTIr.assignRole (LeanRein.SSOTIr.peerBool id) (b 0) (b 1) (b 2),
                    LeanRein.SSOTIr.mutateOwner (LeanRein.SSOTIr.peerBool id) (b 0) (b 1) (b 2) (b 3)]
      IO.println (String.intercalate " " (cells.map toString))
    return 0
  | ["verdict-table"] =>
    for i in [:64] do
      let bit := fun (n : Nat) => i.testBit n
      IO.println (LeanRein.SSOTIr.canSubmitReviewVerdict (bit 0) (bit 1) (bit 2) (bit 3) (bit 4) (bit 5))
    return 0
  | ["fsm-insert", machine, status, replace] =>
    match LeanRein.SSOTIr.allStateMachines.take 3 |>.find? (fun m => m.name == machine) with
    | some m =>
      IO.println (if LeanRein.SSOTIr.acceptsInsert m status (replace == "1") then "allow" else "deny")
      return 0
    | none => return 2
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
  | ["peer-batch"] =>
    let stdin ← IO.getStdin
    let o := LeanRein.SSOTIr.peerBool (id : String → String)
    for line in (← stdin.readToEnd).splitOn "\n" do
      if line.isEmpty then continue
      match line.splitOn "|" with
      | ["connector", t, z, a, owner] =>
        IO.println (LeanRein.SSOTIr.isValidPeerConnectorSpec o t z a owner)
      | ["prepare", en, t, z, i, c, r, req, owner] =>
        IO.println (LeanRein.SSOTIr.canPreparePeerDispatchEgress o (en == "true") t z i c r req owner)
      | ["update", prev, next, same, allow] =>
        IO.println (LeanRein.SSOTIr.canUpdatePeerDispatchEgress o prev next (same == "true") (allow == "true"))
      | _ => return 2
    return 0
  | ["approval-batch"] =>
    let stdin ← IO.getStdin
    let o := LeanRein.SSOTIr.peerBool (id : String → String)
    for line in (← stdin.readToEnd).splitOn "\n" do
      if line.isEmpty then continue
      match line.splitOn "|" with
      | ["role", pk, mr, rr, sc] =>
        IO.println (LeanRein.SSOTIr.canDecideApprovalRoleSpec o pk mr rr sc)
      | ["interactive", st, dm, sc, aa, hr, dev, bio, vis, plen, ch] =>
        IO.println (LeanRein.SSOTIr.canAuthorizeApprovalInteractiveSpec o st dm sc aa
          (hr == "true") (dev == "true") (bio == "true") (vis == "true") (plen == "true") (ch == "true"))
      | ["delegated", dm, sc, aa, act, taint, pa, hasRun] =>
        IO.println (LeanRein.SSOTIr.canAuthorizeApprovalDelegatedSpec o dm sc aa act taint
          (pa == "true") (hasRun == "true"))
      | _ => return 2
    return 0
  | ["loop-batch"] =>
    let stdin ← IO.getStdin
    for line in (← stdin.readToEnd).splitOn "\n" do
      if line.isEmpty then continue
      match line.splitOn "|" with
      | ["scan", vStr, lStr] =>
        match vStr.toNat?, lStr.toNat? with
        | some v, some l => IO.println (LeanRein.LoopGuards.canContinueBoundedScan v l)
        | _, _ => return 2
      | ["progress", vStr, lStr, ovStr] =>
        match vStr.toNat?, lStr.toNat? with
        | some v, some l => IO.println (LeanRein.LoopGuards.canContinueProgressScan v l (ovStr == "true"))
        | _, _ => return 2
      | ["retry", aStr, mStr, rStr] =>
        match aStr.toNat?, mStr.toNat? with
        | some a, some m => IO.println (LeanRein.LoopGuards.canRetryStep a m (rStr == "true"))
        | _, _ => return 2
      | ["run-scan", lStr, availStr] =>
        match lStr.toNat?, availStr.toNat? with
        | some l, some av => IO.println (LeanRein.LoopGuards.runBoundedScan l av)
        | _, _ => return 2
      | ["run-progress", lStr, ovsStr] =>
        match lStr.toNat? with
        | some l =>
          let ovs := if ovsStr.isEmpty then [] else (ovsStr.splitOn ",").map (fun s => s == "1")
          let (steps, ov) := LeanRein.LoopGuards.runProgressScan l ovs
          IO.println s!"{steps},{ov}"
        | none => return 2
      | ["run-retry", mStr, rStr] =>
        match mStr.toNat? with
        | some m =>
          let rs := if rStr.isEmpty then [] else (rStr.splitOn ",").map (fun s => s == "1")
          let (attempts, stop) := LeanRein.LoopGuards.runRetryTrace m rs
          IO.println s!"{attempts},{stop}"
        | none => return 2
      | _ => return 2
    return 0
  | ["replay-batch"] =>
    let stdin ← IO.getStdin
    for line in (← stdin.readToEnd).splitOn "\n" do
      if line.isEmpty then continue
      match line.splitOn "|" with
      | ["compare", fpA, fpB] =>
        IO.println (LeanRein.ReplayAudit.canCompareReplayRuns fpA fpB)
      | ["classify", st, stopReason, denyDomain] =>
        IO.println (LeanRein.ReplayAudit.classifyReplayDecision st stopReason denyDomain)
      | _ => return 2
    return 0
  | ["governance-batch"] =>
    let stdin ← IO.getStdin
    let o := LeanRein.SSOTIr.peerBool (id : String → String)
    for line in (← stdin.readToEnd).splitOn "\n" do
      if line.isEmpty then continue
      match line.splitOn "|" with
      | ["pair", pk, dk, vis] =>
        IO.println (LeanRein.SSOTIr.canPairDeviceSpec o pk dk (vis == "true"))
      | ["playbook", pk, role, bio, riskStr] =>
        match riskStr.toInt? with
        | some r =>
          IO.println (LeanRein.SSOTIr.canConfigureOwnerPlaybookSpec o pk role (bio == "true")
            (decide (r ≥ 0)) (decide (r ≤ LeanRein.SSOTIr.playbookMaxRiskBps)) (decide (r < LeanRein.SSOTIr.playbookBiometricThresholdBps)))
        | none => return 2
      | ["merge_policy", pk, role, trust, diffStr, crStr, expStr] =>
        match diffStr.toInt?, crStr.toInt?, expStr.toInt? with
        | some diff, some cr, some exp =>
          IO.println (LeanRein.SSOTIr.canConfigureMergePolicySpec o pk role (trust == "true")
            (decide (diff > 0))
            (decide (cr ≥ 0) && decide (exp > cr) && decide (exp - cr ≤ LeanRein.SSOTIr.mergePolicyMaxTTLSec)))
        | _, _, _ => return 2
      | _ => return 2
    return 0
  | ["space-batch"] =>
    let stdin ← IO.getStdin
    let o := LeanRein.SSOTIr.peerBool (id : String → String)
    for line in (← stdin.readToEnd).splitOn "\n" do
      if line.isEmpty then continue
      match line.splitOn "|" with
      | ["egress", inf, ch] =>
        IO.println (LeanRein.SSOTIr.canAllowExternalSpaceEgressSpec o inf ch)
      | ["join", active, tz, tr, inf, ch, ed] =>
        IO.println (LeanRein.SSOTIr.canJoinSpaceMemberSpec o (active == "true") tz tr inf ch ed)
      | _ => return 2
    return 0
  | ["rel-keyset-batch"] =>
    let stdin ← IO.getStdin
    for line in (← stdin.readToEnd).splitOn "\n" do
      let t := line.trimAscii.toString
      if t.isEmpty then continue
      -- Input: `<limit>|<ts1>:<id1>,<ts2>:<id2>,...` (already sorted DESC ts, ASC id)
      match t.splitOn "|" with
      | [limStr, rowsStr] =>
        match limStr.toNat? with
        | some lim =>
          let rawPairs := if rowsStr.isEmpty then [] else rowsStr.splitOn ","
          let mut parsed : List LeanRein.RelationalSqlSpec.KeysetRow := []
          for p in rawPairs do
            match p.splitOn ":" with
            | [tsS, idS] =>
              match tsS.toNat? with
              | some ts => parsed := parsed ++ [{ updatedAt := ts, id := idS }]
              | none => return 2
            | _ => return 2
          let collected := LeanRein.RelationalSqlSpec.collectKeysetPages parsed lim (parsed.length + 1) none
          IO.println (String.intercalate "," (collected.map (fun r => s!"{r.updatedAt}:{r.id}")))
        | none => return 2
      | _ => return 2
    return 0
  | ["trace-batch"] =>
    let stdin ← IO.getStdin
    let raw ← stdin.readToEnd
    for ln in raw.splitOn "\n" do
      let t := ln.trimAscii.toString
      if !t.isEmpty then
        IO.println (evalTraceLine t)
    return 0
  | ["itf-trace-batch"] =>
    let stdin ← IO.getStdin
    let raw ← stdin.readToEnd
    for ln in raw.splitOn "\n" do
      let t := ln.trimAscii.toString
      if !t.isEmpty then
        match evalItfTraceLine t with
        | .ok out => IO.println out
        | .error msg =>
          IO.eprintln s!"itf-trace-batch error: {msg}"
          return 2
    return 0
  | ["isolation-batch"] | ["isolation-level-batch"] =>
    let stdin ← IO.getStdin
    for line in (← stdin.readToEnd).splitOn "\n" do
      if line.isEmpty then continue
      let .ok json := Lean.Json.parse line | return 2
      let .ok rows := Lean.fromJson? (α := List (List Nat)) json | return 2
      let decode := if args == ["isolation-batch"] then Isolation.decodeHistory else Isolation.decodeLevels
      let some outcome := decode rows | return 2
      IO.println outcome
    return 0
  | ["sql-profiles"] =>
    for p in RelationalSqlSpec.profiles do
      IO.println (String.intercalate "|" [p.name, p.relation, String.intercalate "," p.operations,
        String.intercalate "," p.columns, p.validation])
    return 0
  | ["hold-updates"] =>
    for line in HoldLifecycleSpec.updateVectors do IO.println line
    return 0
  | ["hold-confirm"] =>
    for line in HoldLifecycleSpec.confirmVectors do IO.println line
    return 0
  | ["views"] =>
    for line in ViewSerializabilitySpec.vectors do IO.println line
    return 0
  | ["hold-leases"] =>
    for line in HoldLifecycleSpec.leaseVectors do IO.println line
    return 0
  | ["resume-vectors"] =>
    for line in CheckpointResumeContract.traces do IO.println line
    return 0
  | ["bag-vectors"] =>
    for line in CheckpointResumeContract.bagVectors do IO.println line
    return 0
  | ["usage-vectors"] =>
    for line in RelationalSqlSpec.usageVectors do IO.println line
    return 0
  | ["sop-masks"] =>
    for i in List.range 64 do
      let h := ProtocolComposition.historyAt i
      let c := ProtocolComposition.callAt i
      IO.println (String.intercalate "|" ([h.member,h.writer,h.ordered,c.writes,c.bounded,c.bound,
        ProtocolComposition.guard h c].map toString ++ [toString (ProtocolComposition.encode h c)]))
    return 0
  | ["derivation-batch"] =>
    let stdin ← IO.getStdin
    for line in (← stdin.readToEnd).splitOn "\n" do
      if line.isEmpty then continue
      let .ok j := Lean.Json.parse line | return 2
      let .ok (root, edges, proof) := Lean.fromJson? (α := Nat × RelationalSqlSpec.Derivation.Edges × RelationalSqlSpec.Derivation.Edges) j | return 2
      IO.println (RelationalSqlSpec.Derivation.verify edges [root] proof)
    return 0
  | ["pending-lease"] =>
    for a in [false, true] do
      for b in [false, true] do IO.println (StatefulConformance.pendingLease a b)
    return 0
  | ["recovery-batch"] =>
    let stdin ← IO.getStdin
    for line in (← stdin.readToEnd).splitOn "\n" do
      if line.isEmpty then continue
      let some out := StatefulConformance.recoveryRow line | return 2
      IO.println out
    return 0
  | ["audit-trace-batch"] =>
    let stdin ← IO.getStdin
    for line in (← stdin.readToEnd).splitOn "\n" do
      if line.isEmpty then continue
      let some out := ProtocolComposition.auditTrace line | return 2
      IO.println out
    return 0
  | ["compose-trace-batch"] | ["sop-batch"] =>
    let stdin ← IO.getStdin
    for line in (← stdin.readToEnd).splitOn "\n" do
      if line.isEmpty then continue
      if args == ["sop-batch"] then
        let some i := line.toNat? | return 2
        if i ≥ 64 then return 2
        IO.println (ProtocolComposition.atIndex i)
      else
        let some out := ProtocolComposition.trace line | return 2
        IO.println out
    return 0
  | ["rel-fork-batch"] | ["rel-anc-batch"] =>
    let stdin ← IO.getStdin
    let raw ← stdin.readToEnd
    for ln in raw.splitOn "\n" do
      let t := ln.trimAscii.toString
      if !t.isEmpty then
        match evalRelForkLine t (args == ["rel-anc-batch"]) with
        | .ok out => IO.println out
        | .error msg =>
          IO.eprintln s!"rel-fork-batch decode error: {msg}"
          return 2
    return 0
  | _ =>
    IO.eprintln "usage: leanrein-oracle <fork-taint|effect-abort|compact-pending|fsm-transition|is-external-target|step-stall|peer-batch|trace-batch|rel-fork-batch|rel-anc-batch> ..."
    return 2

end LeanRein.OracleCli

def main (args : List String) : IO UInt32 :=
  LeanRein.OracleCli.main args
