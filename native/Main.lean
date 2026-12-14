import LeanRein.Api

open LeanRein

private def usage := "leanrein 2.0.1
  version
  check-budget LIMIT SPENT HELD ESTIMATE
  serve --state DIR --provider-port N --model MODEL --budget-micro-usd N --reserve-micro-usd N
        [--port 8080] [--max-tokens 512] [--max-steps 4] [--max-active 4] [--timeout-ms 120000]
        [--input-micro-usd-per-ktok N --output-micro-usd-per-ktok N]
  Both HTTP endpoints are IPv4 loopback only. Optional provider secret: LEANREIN_PROVIDER_TOKEN."

private def prepareDir (dir : System.FilePath) : IO Bool := do
  unless ← dir.pathExists do IO.FS.createDir dir
  unless (← dir.symlinkMetadata).type == .dir do throw (IO.userError "expected a dedicated directory")
  let files := ["service.lock","api.token","operator.token","native-v2.sqlite3",
                "native-v2.sqlite3-wal","native-v2.sqlite3-shm","native-v2.sqlite3-journal"]
  let entries ← dir.readDir
  for entry in entries do
    unless files.contains entry.fileName do throw (IO.userError "expected an empty or v2 state directory")
    let m ← entry.path.symlinkMetadata
    if m.type != .file || m.numLinks != 1 then throw (IO.userError "unsafe state entry")
  if !entries.isEmpty then
    for required in ["service.lock","api.token","operator.token","native-v2.sqlite3"] do
      unless entries.any (fun e => e.fileName == required) do
        throw (IO.userError "incomplete existing state, restore a consistent backup")
    if (← (dir / "native-v2.sqlite3").metadata).byteSize < 100 then
      throw (IO.userError "truncated state database")
  IO.setAccessRights dir { user := { read := true, write := true, execution := true } }
  return entries.isEmpty

private def token (file : System.FilePath) : IO String := do
  let rights : IO.FileRight := { user := { read := true, write := true } }
  if ← file.pathExists then
    IO.setAccessRights file rights
    unless (← file.metadata).byteSize ≤ 66 do throw (IO.userError "invalid token file")
    let text := (← IO.FS.readFile file).trimAscii.toString
    unless text.length == 64 && text.all Char.isHexDigit do throw (IO.userError "invalid token file")
    return text
  let random ← IO.getRandomBytes 32
  unless random.size == 32 do throw (IO.userError "randomness unavailable")
  let mut result := ""
  for b in random do
    result := (result.push (Nat.digitChar (b.toNat / 16))).push (Nat.digitChar (b.toNat % 16))
  let fd ← IO.FS.Handle.mk file .writeNew
  IO.setAccessRights file rights
  fd.putStrLn result
  fd.flush
  return result

private def serve (config : Config) : IO Unit := do
  let fresh ← prepareDir config.dir
  let lock ← IO.FS.Handle.mk (config.dir / "service.lock") (if fresh then .writeNew else .append)
  unless ← lock.tryLock do throw (IO.userError "state directory already locked")
  try
    let h ← Store.connect config fresh
    let api ← token (config.dir / "api.token")
    let operator ← token (config.dir / "operator.token")
    if api == operator || api == config.provider.token || operator == config.provider.token then
      throw (IO.userError "credentials must be distinct")
    Store.recover h
    Api.serve ⟨h, api, operator⟩
  finally
    lock.unlock

private def checkBudget (args : List String) : IO UInt32 := do
  let some [limit,spent,held,estimate] := args.mapM (fun s => if s.length ≤ 16 then s.toNat? else none)
    | IO.eprintln usage; return 2
  let some next := Policy.reserve ⟨limit,spent,held⟩ estimate | IO.println "denied"; return 1
  IO.println next.json.compress
  return 0

def main (args : List String) : IO UInt32 := do
  match args with
  | ["version"] | ["--version"] => IO.println s!"LeanRein {version}"; return 0
  | ["--help"] | ["help"] => IO.println usage; return 0
  | "check-budget" :: fields => checkBudget fields
  | "serve" :: opts =>
    let secret := (← IO.getEnv "LEANREIN_PROVIDER_TOKEN").getD ""
    match cli opts secret with
    | .error message => IO.eprintln message; IO.eprintln usage; return 2
    | .ok config =>
      try serve config; return 0
      catch e => IO.eprintln s!"leanrein: startup failed ({e})"; return 1
  | _ => IO.eprintln usage; return 2
