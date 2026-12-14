import LeanRein.Types
import SQLite.LowLevel
import Std.Sync.Mutex

namespace LeanRein.Store
open Wire

/-- The mutex covers the *whole* transaction on a single connection. No network
    or model invocation occurs under this lock. -/
structure Handle where
  connection : Std.Mutex SQLite
  config : Config
  workers : Std.Mutex (List (String × Task (Except IO.Error Unit)))

def read (h : Handle) (action : SQLite → IO α) : IO α :=
  h.connection.atomically do action (← get)

def transaction (db : SQLite) (action : SQLite → IO α) : IO α := do
  db.exec "BEGIN IMMEDIATE"
  try
    let result ← action db
    db.exec "COMMIT"
    return result
  catch e =>
    if ← db.inTransaction then db.exec "ROLLBACK"
    throw e

def write (h : Handle) (action : SQLite → IO α) : IO α :=
  read h fun db => transaction db action

inductive Param where
  | s (value : String)
  | n (value : Nat)
  | bytes (value : String)

def sql (db : SQLite) (statement : String) (params : List Param := []) : IO SQLite.Stmt := do
  let q ← db.prepare statement
  unless (← q.bindParameterCount).toNat == params.length do
    throw (IO.userError "invalid parameter count")
  let mut i : Int32 := 1
  for p in params do
    match p with
    | .s v =>
      -- No C-string truncation. Unrestricted text always uses the blob path.
      if v.contains '\x00' then throw (IO.userError "unexpected NUL")
      q.bindText i v
    | .n v =>
      if v > 9007199254740991 then throw (IO.userError "integer out of range")
      q.bindInt64 i v.toInt64
    | .bytes v => q.bindBlob i v.toUTF8
    i := i + 1
  return q

def one (db : SQLite) (stmt : String) (ps : List Param := []) : IO SQLite.Stmt := do
  let q ← sql db stmt ps
  unless ← q.step do throw (IO.userError "missing row")
  return q

def modifyOne (db : SQLite) (stmt : String) (ps : List Param := []) : IO Unit := do
  (← sql db stmt ps).exec
  unless (← db.changes) == 1 do throw (IO.userError "unexpected transition")

def number (q : SQLite.Stmt) (i : Int32) : IO Nat := do
  let n := (← q.columnInt64 i).toInt
  if n < 0 then throw (IO.userError "negative amount")
  return n.toNat

def bytes (q : SQLite.Stmt) (i : Int32) : IO String := do
  let some s := String.fromUTF8? (← q.columnBlob i) | throw (IO.userError "invalid UTF-8")
  return s

def budget (db : SQLite) (limit : Nat) : IO Policy.Budget := do
  let q ← one db "SELECT spent,held FROM budget_totals WHERE id=1"
  return ⟨limit, ← number q 0, ← number q 1⟩

def emit (db : SQLite) (id kind : String) (payload : Json) (delta := "") : IO Unit :=
  modifyOne db "INSERT INTO events(run,seq,kind,payload,delta)
    VALUES(?1,1+(SELECT coalesce(max(seq),0) FROM events WHERE run=?1),?2,?3,?4)"
    [.s id, .s kind, .s payload.compress, .bytes delta]

/-- Only v2 owns this database. A v1 database (or an unrelated file) is
    rejected before any schema or journal changes. -/
private def schema := "
  CREATE TABLE runs(
    serial INTEGER PRIMARY KEY,
    id TEXT UNIQUE NOT NULL,
    request_key TEXT UNIQUE NOT NULL,
    prompt BLOB NOT NULL, context BLOB NOT NULL,
    model TEXT NOT NULL, max_tokens INTEGER NOT NULL, max_steps INTEGER NOT NULL,
    budget_limit INTEGER NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('queued','running','completed','failed','cancelled','interrupted')),
    reason TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL DEFAULT(unixepoch()),
    updated_at INTEGER NOT NULL DEFAULT(unixepoch())
  ) STRICT;
  CREATE TABLE calls(
    run TEXT NOT NULL REFERENCES runs(id),
    step INTEGER NOT NULL CHECK(step BETWEEN 1 AND 8),
    phase TEXT NOT NULL CHECK(phase IN ('reserved','dispatched','settled','refunded','reconcile_required')),
    estimate INTEGER NOT NULL CHECK(estimate BETWEEN 1 AND 1000000000000),
    held INTEGER NOT NULL, spent INTEGER NOT NULL CHECK(spent BETWEEN 0 AND 1000000000000),
    method TEXT NOT NULL DEFAULT '',
    reference TEXT NOT NULL DEFAULT '',
    input_tokens INTEGER NOT NULL DEFAULT 0, output_tokens INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT(unixepoch()),
    updated_at INTEGER NOT NULL DEFAULT(unixepoch()),
    CHECK(held = CASE WHEN phase IN ('reserved','dispatched','reconcile_required') THEN estimate ELSE 0 END),
    CHECK(phase='settled' OR spent=0),
    CHECK((method='operator') = (reference<>'')),
    PRIMARY KEY(run,step)
  ) STRICT;
  CREATE UNIQUE INDEX operator_reference ON calls(reference) WHERE reference<>'';
  CREATE UNIQUE INDEX one_open_call ON calls(run) WHERE held>0;
  CREATE TABLE events(
    run TEXT NOT NULL REFERENCES runs(id), seq INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('queued','running','delta','tool','terminal')),
    payload TEXT NOT NULL, delta BLOB NOT NULL,
    created_at INTEGER NOT NULL DEFAULT(unixepoch()),
    PRIMARY KEY(run,seq)
  ) STRICT;
  CREATE UNIQUE INDEX one_terminal ON events(run) WHERE kind='terminal';
  PRAGMA application_id=1280464434;
  PRAGMA user_version=1;"

/-- Both amounts change with their call, including cancellation, late receipts,
    recovery and operator reconciliation. A missing singleton aborts the write. -/
private def totalTriggers : List (String × String) :=
  [("calls_total_insert", "AFTER INSERT ON calls BEGIN
      UPDATE budget_totals SET spent=spent+NEW.spent, held=held+NEW.held WHERE id=1;"),
   ("calls_total_update", "AFTER UPDATE OF spent,held ON calls BEGIN
      UPDATE budget_totals SET spent=spent-OLD.spent+NEW.spent, held=held-OLD.held+NEW.held WHERE id=1;"),
   ("calls_total_delete", "AFTER DELETE ON calls BEGIN
      UPDATE budget_totals SET spent=spent-OLD.spent, held=held-OLD.held WHERE id=1;")].map
    fun (name, body) => (name, "CREATE TRIGGER " ++ name ++ " " ++ body ++
      " SELECT RAISE(ABORT,'missing budget totals') WHERE changes()<>1; END")

private def installTotals (db : SQLite) : IO Unit := do
  db.exec "CREATE TABLE budget_totals(
      id INTEGER PRIMARY KEY CHECK(id=1),
      spent INTEGER NOT NULL CHECK(spent BETWEEN 0 AND 9007199254740991),
      held INTEGER NOT NULL CHECK(held BETWEEN 0 AND 9007199254740991)
    ) STRICT;
    INSERT INTO budget_totals SELECT 1,coalesce(sum(spent),0),coalesce(sum(held),0) FROM calls;
    CREATE INDEX active_runs ON runs(status) WHERE status IN ('queued','running');"
  for (_, ddl) in totalTriggers do db.exec ddl
  db.exec "PRAGMA user_version=2"

/-- Recheck once on reopening, before recovery writes. Never repair a mismatch
    by overwriting either the stored totals or the underlying ledger. -/
private def verifyTotals (db : SQLite) : IO Unit := do
  for (name, ddl) in totalTriggers do
    let q ← one db "SELECT sql FROM sqlite_schema WHERE type='trigger' AND name=?" [.s name]
    unless (← q.columnText 0) == ddl do throw (IO.userError "unexpected budget trigger")
  let totals ← budget db 0
  let q ← one db "SELECT coalesce(sum(spent),0),coalesce(sum(held),0) FROM calls"
  unless totals.spent == (← number q 0) && totals.held == (← number q 1) do
    throw (IO.userError "inconsistent budget totals")

private def checkSchema (db : SQLite) : IO Nat := do
  let id ← number (← one db "PRAGMA application_id") 0
  let rev ← number (← one db "PRAGMA user_version") 0
  let count ← number (← one db "SELECT count(*) FROM sqlite_schema") 0
  if id == 0 && rev == 0 && count == 0 then return 0
  unless id == 1280464434 && (rev == 1 || rev == 2) do throw (IO.userError "unsupported state database")
  return rev

def connect (config : Config) (fresh : Bool) : IO Handle := do
  let mode := if fresh then SQLite.Mode.readWriteCreate else SQLite.Mode.readWrite
  let db ← SQLite.openWith (config.dir / "native-v2.sqlite3") { mode, threading := some .fullmutex } none 5000
  let rev ← checkSchema db
  unless (rev == 0) == fresh do throw (IO.userError "state history mismatch")
  db.exec "PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;"
  unless (← number (← one db "PRAGMA foreign_keys") 0) == 1 &&
      (← (← one db "PRAGMA journal_mode").columnText 0) == "wal" &&
      (← number (← one db "PRAGMA synchronous") 0) == 2 do
    throw (IO.userError "cannot establish durable storage")
  transaction db fun conn => do
    if fresh then conn.exec schema
    if rev < 2 then installTotals conn else verifyTotals conn
  return ⟨← Std.Mutex.new db, config, ← Std.Mutex.new []⟩

end LeanRein.Store
