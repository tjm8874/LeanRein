import LeanRein.Queries

namespace LeanRein.Store
open Wire

/-- Convert the proved ledger transition into the amount for one new database row. -/
@[noinline] def reservation (b : Policy.Budget) (estimate : Nat) : Option Nat := do
  let next ← Policy.reserve b estimate
  return next.held - b.held

/-- Exact agreement at the ledger boundary, including a positive reservation
    that consumes the last available microdollar. -/
theorem reservation_exact (b : Policy.Budget) (n : Nat) :
    reservation b n = (Policy.reserve b n).map (fun next => next.held - b.held) ∧
    reservation b n = (if 0 < n ∧ b.spent + b.held + n ≤ b.limit then some n else none) := by
  by_cases h : 0 < n ∧ b.spent + b.held + n ≤ b.limit <;>
    simp [reservation, Policy.reserve, Policy.canReserve, h]

private def addCall (db : SQLite) (id : String) (step estimate : Nat) : IO Unit := do
  modifyOne db "INSERT INTO calls(run,step,phase,estimate,held,spent) VALUES(?1,?2,'reserved',?3,?3,0)"
    [.s id, .n step, .n estimate]
  emit db id "queued" (Json.mkObj [("step", .num step)])

def submit (h : Handle) (req : RunRequest) : IO (Reply × Option String) :=
  write h fun db => do
    let ctx := req.context.compress
    let existing ← sql db "SELECT id,prompt,context FROM runs WHERE request_key=?" [.s req.key]
    if ← existing.step then
      if (← bytes existing 1) != req.prompt || (← bytes existing 2) != ctx then
        return (failure .conflict "idempotency_conflict", none)
      return (← snapshot db (← existing.columnText 0), none)
    let b ← budget db h.config.limit
    let some amount := reservation b h.config.estimate
      | return (failure .conflict "budget_exhausted", none)
    let active ← one db "SELECT count(*) FROM runs WHERE status IN ('queued','running')"
    if (← number active 0) ≥ h.config.maxActive then return (failure .busy "too_many_runs", none)
    let id ← (← one db "SELECT lower(hex(randomblob(16)))").columnText 0
    modifyOne db "INSERT INTO runs(id,request_key,prompt,context,model,max_tokens,max_steps,budget_limit,status)
      VALUES(?,?,?,?,?,?,?,?,'queued')"
      [.s id, .s req.key, .bytes req.prompt, .bytes ctx, .s h.config.provider.model,
       .n h.config.maxTokens, .n h.config.maxSteps, .n h.config.limit]
    addCall db id 1 amount
    return (← snapshot db id .accepted, some id)

@[noinline] def dispatchTarget (status phase : String) : Option String :=
  if Policy.dispatchable status phase then some "running" else none

/-- Commit the dispatch marker before the first possible write to the peer.
    A crash inside this window can over-reserve but can never cause an automatic retry. -/
def claim (h : Handle) (id : String) (step : Nat) : IO Bool :=
  write h fun db => do
    let q ← sql db "SELECT status,phase FROM runs JOIN calls ON id=run WHERE id=? AND step=?" [.s id, .n step]
    unless ← q.step do return false
    let some target := dispatchTarget (← q.columnText 0) (← q.columnText 1) | return false
    modifyOne db "UPDATE runs SET status=?,updated_at=unixepoch() WHERE id=? AND status='queued'" [.s target, .s id]
    modifyOne db "UPDATE calls SET phase='dispatched',updated_at=unixepoch()
      WHERE run=? AND step=? AND phase='reserved'" [.s id, .n step]
    emit db id "running" (Json.mkObj [("step", .num step)])
    return true

private def active (db : SQLite) (id : String) (step : Nat) : IO Bool := do
  (← sql db "SELECT 1 FROM calls WHERE run=? AND step=? AND phase='dispatched'" [.s id, .n step]).step

def stopped (h : Handle) (id : String) (step : Nat) : IO Bool :=
  read h fun db => do return !(← active db id step)

def appendDelta (h : Handle) (id : String) (step : Nat) (text : String) : IO Unit :=
  write h fun db => do
    unless ← active db id step do throw (IO.userError "run ended")
    emit db id "delta" (Json.mkObj [("step", .num step), ("text", .str text)]) text

private def terminal (db : SQLite) (id status reason : String) : IO Unit := do
  modifyOne db "UPDATE runs SET status=?,reason=?,updated_at=unixepoch()
    WHERE id=? AND status IN ('running','queued')" [.s status, .s reason, .s id]
  emit db id "terminal" (Json.mkObj [("status", .str status), ("reason", .str reason)])

structure Evidence where
  sent : Bool
  bill : Option Nat := none
  method : String := ""
  inputs : Nat := 0
  outputs : Nat := 0

@[noinline] def posting (totalSpent estimate : Nat) (e : Evidence) : Policy.Posting :=
  let bill := e.bill.filter fun n => n ≤ maxAmount && totalSpent + n ≤ 9007199254740991
  Policy.post estimate e.sent bill

/-- Map an unrepresentable amount to uncertainty, never to a wrapped integer.
    An open posting keeps its original estimate, even after a config change. -/
private def postCall (db : SQLite) (id : String) (step estimate : Nat) (e : Evidence) :
    IO Policy.Posting := do
  let total ← budget db 0
  let p := posting total.spent estimate e
  let method := if !e.sent then "pre_send" else if p.held > 0 then "unknown" else e.method
  modifyOne db "UPDATE calls SET phase=?,held=?,spent=?,method=?,input_tokens=?,output_tokens=?,
    updated_at=unixepoch() WHERE run=? AND step=? AND phase IN ('reserved','dispatched','reconcile_required')"
    [.s p.state, .n p.held, .n p.spent, .s method, .n e.inputs, .n e.outputs, .s id, .n step]
  return p

/-- Settlement, tool event, and admission of the next step share one transaction.
    A concurrent cancellation wins if it has already closed this call. -/
def finish (h : Handle) (id : String) (step : Nat) (e : Evidence) (reason : String)
    (toolKeys : List String) : IO Bool :=
  write h fun db => do
    unless ← active db id step do
      -- Cancellation may have won the state transition while a final, valid
      -- receipt was already on the way to the ledger. Preserve that receipt
      -- without emitting a second terminal event or starting another call.
      let late ← sql db "SELECT estimate FROM calls JOIN runs ON run=id
        WHERE id=? AND step=? AND status='cancelled' AND phase='reconcile_required'" [.s id, .n step]
      if (← late.step) && (!e.sent || e.bill.isSome) then
        discard <| postCall db id step (← number late 0) e
      return false
    let p ← postCall db id step h.config.estimate e
    if !reason.isEmpty then
      terminal db id "failed" reason
    else if toolKeys.isEmpty then
      terminal db id "completed" ""
    else if p.state != "settled" then
      terminal db id "failed" "unpriced_step"
    else if step ≥ h.config.maxSteps then
      terminal db id "failed" "step_limit"
    else
      let b ← budget db h.config.limit
      let some amount := reservation b h.config.estimate | do
        terminal db id "failed" "budget_exhausted"
        return false
      emit db id "tool" (Json.mkObj [("step", .num step), ("name", .str "lookup_context"),
                                    ("keys", .arr (toolKeys.toArray.map Json.str))])
      modifyOne db "UPDATE runs SET status='queued',updated_at=unixepoch() WHERE id=?" [.s id]
      addCall db id (step + 1) amount
      return true
    return false

private def abortRun (db : SQLite) (id status reason : String) : IO Unit := do
  let q ← sql db "SELECT step,estimate,phase FROM calls WHERE run=? AND phase IN ('reserved','dispatched')" [.s id]
  unless ← q.step do return
  let sent := (← q.columnText 2) == "dispatched"
  discard <| postCall db id (← number q 0) (← number q 1) { sent }
  terminal db id status reason

def abort (h : Handle) (id status reason : String) : IO Unit :=
  write h fun db => abortRun db id status reason

def cancel (h : Handle) (id : String) : IO Reply :=
  write h fun db => do
    abortRun db id "cancelled" "client_cancelled"
    snapshot db id

def recover (h : Handle) : IO Unit :=
  write h fun db => do
    let q ← sql db "SELECT id FROM runs WHERE status IN ('queued','running')"
    let mut ids := #[]
    while ← q.step do ids := ids.push (← q.columnText 0)
    for id in ids do abortRun db id "interrupted" "service_restarted"
    let check ← one db "SELECT count(*) FROM runs WHERE status IN ('queued','running')
      OR NOT EXISTS (SELECT 1 FROM events WHERE run=id AND kind='terminal')
      OR EXISTS (SELECT 1 FROM calls WHERE run=id AND phase IN ('reserved','dispatched'))"
    unless (← number check 0) == 0 do throw (IO.userError "inconsistent run history")

private def confirmation (db : SQLite) (id : String) (receipt : Reconciliation) : IO Reply := do
  let q ← one db "SELECT status,step FROM runs JOIN calls ON run=id WHERE id=? AND reference=?"
    [.s id, .s receipt.reference]
  return ⟨.ok, Json.mkObj [("run_id", .str id), ("status", .str (← q.columnText 0)),
    ("step", .num (← number q 1)), ("billing_state", .str "settled"),
    ("cost_micro_usd", .num receipt.cost), ("reference", .str receipt.reference)]⟩

def reconcile (h : Handle) (id : String) (receipt : Reconciliation) : IO Reply :=
  write h fun db => do
    let q ← sql db "SELECT phase,method,reference,spent,step FROM calls WHERE run=? ORDER BY step DESC LIMIT 1" [.s id]
    unless ← q.step do return failure .missing "unknown_run"
    if (← q.columnText 0) != "reconcile_required" then
      if (← q.columnText 1) == "operator" && (← q.columnText 2) == receipt.reference &&
          (← number q 3) == receipt.cost then return ← confirmation db id receipt
      return failure .conflict "not_pending"
    -- A cancelled worker can still observe a final bill. Wait for it to
    -- finish before accepting a human decision on an uncertain cost.
    let draining ← h.workers.atomically do
      for (run, task) in ← get do
        if run == id && !(← IO.hasFinished task) then return true
      return false
    if draining then return failure .conflict "settlement_in_progress"
    if ← (← sql db "SELECT 1 FROM calls WHERE reference=?" [.s receipt.reference]).step then
      return failure .conflict "reference_in_use"
    let total ← budget db h.config.limit
    if total.spent + receipt.cost > 9007199254740991 then return failure .conflict "ledger_full"
    modifyOne db "UPDATE calls SET phase='settled',held=0,spent=?,method='operator',
      reference=?,updated_at=unixepoch() WHERE run=? AND step=? AND phase='reconcile_required'"
      [.n receipt.cost, .s receipt.reference, .s id, .n (← number q 4)]
    modifyOne db "UPDATE runs SET updated_at=unixepoch() WHERE id=?" [.s id]
    confirmation db id receipt

end LeanRein.Store
