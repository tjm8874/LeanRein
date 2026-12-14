import LeanRein.Provider

/-! Driver for native/test_provider/run.py. All credentials here are synthetic.
    One bounded command per line lets the fixture check repeated cancellations
    and clean connection release in the same process. -/
open LeanRein.Provider Wire

private def write (value : Json) : IO Unit := do
  let stdout ← IO.getStdout
  stdout.putStrLn value.compress
  stdout.flush

private def statusName : Status → String
  | .completed => "completed"
  | .stopped => "stopped"
  | .timeout => "timeout"
  | .failed => "failed"
  | .unknown => "unknown"

private def tool : Json := Json.mkObj [
  ("type", .str "function"), ("function", Json.mkObj [
    ("name", .str "read_file"), ("parameters", Json.mkObj [("type", .str "object")])])]

private def encodeUsage : Option Usage → Json
  | none => .null
  | some usage => Json.mkObj [
    ("prompt", .num usage.promptTokens), ("completion", .num usage.completionTokens),
    ("cost", (usage.costMicroUsd.map fun n => Json.num n).getD .null)]

private def capacityProbe (cfg : Config) (messages : Array Json) (count : Nat) : IO Unit := do
  let stop ← Std.Mutex.new false
  let cancel : IO Bool := stop.atomically get
  let run := chat cfg messages 16 cancel (fun _ => pure ())
  let mut jobs := #[]
  for _ in [:count] do jobs := jobs.push (← IO.asTask run .dedicated)
  -- The fixture confirms every connection is open before authorizing the probe.
  let line ← (← IO.getStdin).getLine
  unless line == "probe\n" do throw (IO.userError "missing capacity probe")
  let probe ← run
  stop.atomically (set true)
  for job in jobs do
    let .ok result ← IO.wait job | throw (IO.userError "unexpected request exception")
    unless result.status == .stopped && result.dispatched do
      throw (IO.userError "capacity request did not stop cleanly")
  write (Json.mkObj [("error", .str probe.error), ("dispatched", .bool probe.dispatched),
                     ("stopped", .num count)])

private def guardProbe (cfg : Config) (messages : Array Json) : IO Unit := do
  let visible ← IO.mkRef ""
  let guard ← newGuard cfg.token (fun chunk => visible.modify (· ++ chunk))
  let call := chat cfg messages 16 (pure false) guard.feed #[tool]
  let first ← call
  unless first.status == .completed && first.toolCalls.size == 1 do
    throw (IO.userError "missing first guard probe step")
  let intermediate ← visible.get
  let second ← call
  -- Attempt flush even on a failed stream to verify the guard fails closed.
  let flushed ← guard.flush.toBaseIO
  let later ← (guard.feed "unexpected").toBaseIO
  write (Json.mkObj [("intermediate", .str intermediate),
    ("status", .str (statusName second.status)), ("error", .str second.error),
    ("flushed", .bool flushed.toOption.isSome), ("closed", .bool later.toOption.isNone),
    ("visible", .str (← visible.get))])

private def runCase (j : Json) : IO Unit := do
  let nat := fun (field : String) (fallback : Nat) =>
    ((j.getObjValD field).getNat?).toOption.getD fallback
  let flag := fun (name : String) => j.getObjValD name == .bool true
  let token := if flag "badToken" then "header\r\nInjected: yes"
    else if flag "auth" then "test-only-credential-abcab" else ""
  let cfg : Config := { port := (nat "port" 0).toUInt16, model := "fixture-v1",
                        timeoutMs := nat "timeout" 2000, token }
  let copies := if flag "oversized" then 65536 else if flag "pressure" then 65400
    else if flag "large" then 4096 else 0
  let prompt := if copies > 0 then String.join (List.replicate copies
      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
    else "Return OK 🌍"
  let messages := #[Json.mkObj [("role", .str "user"), ("content", .str prompt)]]
  if flag "guard" then return ← guardProbe cfg messages
  if flag "capacity" then
    return ← capacityProbe cfg messages (if flag "onePending" then 31 else 32)
  let defs := if flag "tools" then #[tool] else #[]
  let start ← IO.monoMsNow
  let stopMs := nat "cancel" 10000000
  let cancelled : IO Bool := do return (← IO.monoMsNow) - start >= stopMs
  let delta := fun text => do
    if flag "callbackError" then throw (IO.userError token)
    write (Json.mkObj [("delta", .str text)])
  let r ← chat cfg messages (nat "maxTokens" 16) cancelled delta defs
  let elapsed := (← IO.monoMsNow) - start
  let calls := r.toolCalls.map (fun c => Json.mkObj [
    ("id", .str c.id), ("name", .str c.name), ("arguments", .str c.arguments)])
  write (Json.mkObj [
    ("status", .str (statusName r.status)), ("error", .str r.error),
    ("dispatched", .bool r.dispatched), ("usage", encodeUsage r.usage),
    ("text", .str r.text), ("finish", .str r.finishReason), ("calls", .arr calls),
    ("elapsed", .num elapsed)])

private def checkFrames (pieces : Array ByteArray) : Except String Unit := do
  let mut http : Http.Reader := {}
  let mut sse : Sse.Reader := {}
  let mut payloads := #[]
  for piece in pieces do
    let (r, body) ← Http.feed http piece
    http := r
    let (d, events) ← Sse.feed sse body
    sse := d
    payloads := payloads ++ events
  Http.eof http
  Sse.finish sse
  unless http.format == .sse && payloads == #["🌍"] do throw "wrong SSE payload"

/-- Every split position, including within chunk extensions, CRLF, UTF-8,
    and the trailer section. Independent of the OS coalescing TCP writes. -/
private def boundaries : IO Nat := do
  let sample := "data: 🌍\r\n\r\ndata: [DONE]\r\n\r\n"
  let size := String.ofList (Nat.toDigits 16 sample.utf8ByteSize)
  let raw := ("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n" ++
    "Transfer-Encoding: chunked\r\n\r\n" ++ size ++ ";key=\"value\"\r\n" ++
    sample ++ "\r\n0\r\nX-Checksum: yes\r\n\r\n").toUTF8
  for i in [:raw.size + 1] do
    IO.ofExcept (checkFrames #[raw.extract 0 i, raw.extract i raw.size])
  IO.ofExcept (checkFrames (raw.data.map fun b => ByteArray.empty.push b))
  return raw.size + 2

def main : IO Unit := do
  write (Json.mkObj [("boundaries", .num (← boundaries))])
  let stdin ← IO.getStdin
  for _ in [:4096] do
    let line ← stdin.getLine
    if line.isEmpty then break
    let .ok j := parseJson line | throw (IO.userError "bad test command")
    runCase j
