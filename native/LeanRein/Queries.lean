import LeanRein.Database

namespace LeanRein.Store
open Wire

def phaseForApi (phase : String) : String :=
  if phase == "dispatched" then "reserved" else phase

def snapshot (db : SQLite) (id : String) (code := Code.ok) : IO Reply := do
  let run ← sql db "SELECT status,reason,model,created_at,updated_at,serial,max_tokens,max_steps,budget_limit
    FROM runs WHERE id=?" [.s id]
  unless ← run.step do return failure .missing "unknown_run"
  let parts ← one db "SELECT coalesce(group_concat(delta,''), '') FROM
    (SELECT delta FROM events WHERE run=? AND kind='delta' ORDER BY seq)" [.s id]
  let calls ← sql db "SELECT step,phase,estimate,spent,held,method,reference,input_tokens,output_tokens,
    created_at,updated_at FROM calls WHERE run=? ORDER BY step" [.s id]
  let mut history := #[]
  let mut billing := ""
  let mut charged := 0
  let mut held := 0
  let mut inputs := 0
  let mut outputs := 0
  while ← calls.step do
    let phase ← calls.columnText 1
    billing := phaseForApi phase
    let spent ← number calls 3
    let reserved ← number calls 4
    let prompt ← number calls 7
    let completion ← number calls 8
    charged := charged + spent
    held := held + reserved
    inputs := inputs + prompt
    outputs := outputs + completion
    history := history.push <| Json.mkObj [
      ("step", .num (← number calls 0)), ("phase", .str phase),
      ("estimate_micro_usd", .num (← number calls 2)), ("spent_micro_usd", .num spent),
      ("reserved_micro_usd", .num reserved), ("method", .str (← calls.columnText 5)),
      ("reference", .str (← calls.columnText 6)), ("input_tokens", .num prompt),
      ("output_tokens", .num completion), ("created_at", .num (← number calls 9)),
      ("updated_at", .num (← number calls 10))]
  return ⟨code, Json.mkObj [
    ("run_id", .str id), ("status", .str (← run.columnText 0)), ("reason", .str (← run.columnText 1)),
    ("model", .str (← run.columnText 2)), ("created_at", .num (← number run 3)),
    ("updated_at", .num (← number run 4)), ("serial", .num (← number run 5)),
    ("max_tokens", .num (← number run 6)), ("max_steps", .num (← number run 7)),
    ("budget_limit_micro_usd", .num (← number run 8)), ("text", .str (← bytes parts 0)),
    ("billing_state", .str billing), ("spent_micro_usd", .num charged),
    ("reserved_micro_usd", .num held), ("input_tokens", .num inputs),
    ("output_tokens", .num outputs), ("calls", .arr history)]⟩

def listRuns (db : SQLite) (before : Nat) (pending : Bool) : IO Json := do
  let q ← sql db "SELECT serial,id,status,runs.created_at,phase FROM runs JOIN calls ON run=id
    WHERE serial<? AND step=(SELECT max(c.step) FROM calls c WHERE c.run=runs.id)
    AND (?=0 OR phase='reconcile_required') ORDER BY serial DESC LIMIT 101"
    [.n before, .n (if pending then 1 else 0)]
  let mut entries := #[]
  let mut serial := 0
  let mut cursor := Json.null
  while ← q.step do
    if entries.size == 100 then
      cursor := Json.num serial
      break
    serial ← number q 0
    entries := entries.push <| Json.mkObj [
      ("serial", .num serial), ("run_id", .str (← q.columnText 1)), ("status", .str (← q.columnText 2)),
      ("created_at", .num (← number q 3)), ("billing_state", .str (phaseForApi (← q.columnText 4)))]
  return Json.mkObj [("runs", .arr entries), ("next_before", cursor)]

structure Page where
  cursor : Nat
  body : String
  done : Bool

/-- The cursor is local to the run. Fetch a bounded page without holding a
    transaction while waiting on a client. -/
def events (db : SQLite) (id : String) (cursor : Nat) : IO Page := do
  let q ← sql db "SELECT seq,kind,payload FROM events WHERE run=? AND seq>? ORDER BY seq LIMIT 32"
    [.s id, .n cursor]
  let mut pos := cursor
  let mut body := ""
  let mut done := false
  while ← q.step do
    pos ← number q 0
    let kind ← q.columnText 1
    let data ← q.columnText 2
    body := body ++ s!"id: {pos}\nevent: {kind}\ndata: {data}\n\n"
    if kind == "terminal" then done := true
    if body.utf8ByteSize ≥ 65536 then break
  if body.isEmpty then
    done ← (← sql db "SELECT 1 FROM events WHERE run=? AND kind='terminal' AND seq<=?"
      [.s id, .n cursor]).step
  return ⟨pos, body, done⟩

def cursorLimit (db : SQLite) (id : String) : IO Nat := do
  let q ← one db "SELECT coalesce(max(seq),0) FROM events WHERE run=?" [.s id]
  number q 0

end LeanRein.Store
