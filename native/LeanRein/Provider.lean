import LeanRein.ProviderProtocol
import LeanRein.ProviderHttp
import LeanRein.ProviderSse
import Std.Async.TCP
import Std.Sync.Mutex

/-! Bounded, single-attempt OpenAI-compatible client. The destination and path
    are fixed by construction. No DNS, redirects, environment proxies, external
    commands, or automatic retries are involved. -/
namespace LeanRein.Provider
open Wire

private abbrev Client := Std.Async.TCP.Socket.Client
private abbrev Request := ExceptT String IO

private def checked (v : Except String α) : Request α :=
  match v with
  | .ok x => pure x
  | .error code => throw code

private def requestBytes (cfg : Config) (messages : Array Json) (maxTokens : Nat)
    (defs : Array Json) : Except String (ByteArray × ByteArray) := do
  if maxTokens == 0 || maxTokens > 1048576 || messages.isEmpty || messages.size > 4096 then
    throw "invalid_request"
  let payload := Json.mkObj ([
    ("model", .str cfg.model), ("messages", .arr messages), ("max_tokens", .num maxTokens),
    ("stream", .bool true), ("stream_options", Json.mkObj [("include_usage", .bool true)])] ++
    if defs.isEmpty then [] else [("tools", .arr defs)])
  let body := payload.compress.toUTF8
  if body.size > 4 * 1024 * 1024 then throw "request_too_large"
  let auth := if cfg.token.isEmpty then "" else "Authorization: Bearer " ++ cfg.token ++ "\r\n"
  let head := "POST /v1/chat/completions HTTP/1.1\r\n" ++
    s!"Host: 127.0.0.1:{cfg.port}\r\n" ++ "Connection: close\r\n" ++
    "Content-Type: application/json\r\nAccept: text/event-stream, application/json\r\n" ++
    "Accept-Encoding: identity\r\n" ++ auth ++ s!"Content-Length: {body.size}\r\n\r\n"
  return (head.toUTF8, body)

-- libuv supports cancelling a pending read. Pending connects and writes
-- can only be abandoned. Keep them in the same global capacity bound as
-- active exchanges until the native operation has actually finished.
private abbrev Job := Task (Option (Except IO.Error Unit))

private structure Load where
  active : Nat := 0
  pending : Array Job := #[]
  deriving Inhabited

private initialize capacity : Std.Mutex Load ← Std.Mutex.new {}

private def reserve : BaseIO Bool :=
  capacity.atomically do
    let load ← get
    let live ← load.pending.filterM fun job => do return !(← IO.hasFinished job)
    if load.active + live.size >= 32 then return false
    set ({ active := load.active + 1, pending := live } : Load)
    return true

private def release (last : Option Job) : BaseIO Unit :=
  capacity.atomically do
    let load ← get
    let mut pending := load.pending
    if let some job := last then
      unless ← IO.hasFinished job do pending := pending.push job
    set ({ active := load.active - 1, pending } : Load)

private structure Matcher where
  token : String
  tokenBytes : ByteArray
  table : Array Nat

private def validToken (token : String) : Bool :=
  token.utf8ByteSize <= 4096 && token.all (fun c => '!' <= c && c <= '~')

private def matcher (token : String) : Matcher :=
  { token, tokenBytes := token.toUTF8,
    table := (String.Slice.Pattern.ForwardSliceSearcher.buildTable token.toSlice).toArray }

private structure Exchange where
  lastJob : IO.Ref (Option Job)
  deadline : Nat
  cancelled : IO Bool
  onDelta : String → IO Unit
  dispatched : IO.Ref Bool
  usage : IO.Ref (Option Usage)
  credential : Matcher

private def check (x : Exchange) : Request Unit := do
  if (← IO.checkCanceled) || (← x.cancelled) then throw "cancelled"
  if (← IO.monoMsNow) >= x.deadline then throw "timeout"

/-- Poll only an outstanding libuv operation. The deadline covers connect, write,
    and every read combined. No orphaned reader task is spawned on timeout. -/
private def waitFor (x : Exchange) (op : IO (IO.Promise (Except IO.Error α)))
    (code : String)
    (track : Task (Option (Except IO.Error α)) → BaseIO Unit := fun _ => pure ()) :
    Request α := do
  let .ok promise ← op.toBaseIO | throw code
  let task := promise.result?
  track task
  let budget := x.deadline - (← IO.monoMsNow)
  for i in [:budget + 2] do
    if ← IO.hasFinished task then
      let some (.ok value) ← IO.wait task | throw code
      return value
    check x
    let delay := min (if i < 2 then 1 else 10) (x.deadline - (← IO.monoMsNow))
    IO.sleep delay.toUInt32
  throw "timeout"

private def sendRequest (x : Exchange) (client : Client) (head body : ByteArray) :
    Request Unit := do
  let send : Array ByteArray → Request Unit := fun bytes => do
    check x
    x.dispatched.set true
    waitFor x (client.native.send bytes) "send_failed" (fun job => x.lastJob.set (some job))
  let block := 32768
  if body.size <= block then
    send #[head, body]
  else
    -- Avoid queuing the whole request behind a non-reading peer. In
    -- particular, keep the last byte until all earlier writes have completed.
    let stop := body.size - 1
    for n in [:(stop + block - 1) / block] do
      let part := body.extract (n * block) (min ((n + 1) * block) stop)
      send (if n == 0 then #[head, part] else #[part])
    send #[body.extract stop body.size]

/-- Hold back just the suffix that might be the beginning of the credential.
    A hostile loopback peer cannot reflect the token across consecutive deltas.
    The token is ASCII, so a byte match is also a character boundary. -/
private def safeDelta (x : Matcher) (pending : Nat) (delta : String) :
    Except String (Nat × String) := do
  if x.token.isEmpty then return (0, delta)
  let mut matched := pending
  for b in delta.toUTF8 do
    for _ in [:matched + 1] do
      if x.tokenBytes[matched]? == some b then
        matched := matched + 1
        if matched == x.tokenBytes.size then throw "credential_echo"
        break
      if matched == 0 then break
      matched := x.table[matched - 1]?.getD 0
  let combined := (x.token.take pending).toString ++ delta
  return (matched, (combined.dropEnd matched).toString)

/-- One sequential output stream, potentially spanning several model calls.
    Flush only after the last successful step. A match, a failing callback,
    or a flush closes this guard permanently. -/
structure Guard where
  feed : String → IO Unit
  flush : IO Unit

/-- Create a run-scoped credential filter using the same incremental matcher
    as the per-call client. Only a count is retained between fragments.
    On failure no further callback can release the buffered suffix. -/
def newGuard (token : String) (emit : String → IO Unit) : IO Guard := do
  unless validToken token do throw (IO.userError "invalid_provider_config")
  let key := matcher token
  let state ← Std.Mutex.new (some 0 : Option Nat)
  let take : IO Nat := do
    let current ← state.atomically do
      let current ← get
      set (none : Option Nat)
      return current
    let some n := current | throw (IO.userError "guard_closed")
    return n
  let feed := fun delta => do
    let n ← take
    let (pending, visible) ← IO.ofExcept (safeDelta key n delta)
    unless visible.isEmpty do emit visible
    state.atomically (set (some pending))
  let flush := do
    let n ← take
    if n != 0 then emit (token.take n).toString
  return { feed, flush }

private def emit (x : Exchange) (delta : String) : Request Unit := do
  if !delta.isEmpty then
    check x
    let .ok _ ← (x.onDelta delta).toBaseIO | do
      check x
      throw "delta_callback_failed"

private structure Output where
  reply : Protocol.Reply := {}
  pending : Nat := 0

private def accept (x : Exchange) (s : Output) (payload : String) (stream : Bool) :
    Request Output := do
  let (reply, delta) ← checked (Protocol.ingest s.reply payload stream)
  x.usage.set reply.usage
  let (pending, visible) ← checked (safeDelta x.credential s.pending delta)
  emit x visible
  return { reply, pending }

private def detect (body : ByteArray) : Http.Format := Id.run do
  for byte in body do
    unless byte == 9 || byte == 10 || byte == 13 || byte == 32 do
      return if byte == 123 || byte == 91 then .json else .sse
  return .detect

private def receive (x : Exchange) (client : Client) (allowed : Array String) :
    Request Result := do
  let mut http : Http.Reader := {}
  let mut sse : Sse.Reader := {}
  let mut json := ByteArray.empty
  let mut out : Output := {}
  for _ in [:Http.maxWire + 1] do
    check x
    let chunk ← waitFor x (client.native.recv? 16384) "receive_failed"
    let some bytes := chunk | break
    if bytes.isEmpty then break
    let (next, body) ← checked (Http.feed http bytes)
    http := next
    if !body.isEmpty then
      if http.format == .detect then http := { http with format := detect body }
      match http.format with
      | .sse =>
        let (reader, events) ← checked (Sse.feed sse body)
        sse := reader
        for event in events do out ← accept x out event true
      | .json => json := body.copySlice 0 json json.size body.size false
      | .detect => pure ()
    if http.phase == .complete || (http.phase == .closeDelimited && sse.done) then break
  checked (Http.eof http)
  match http.format with
  | .sse => checked (Sse.finish sse)
  | .json =>
    let some payload := String.fromUTF8? json | throw "invalid_utf8"
    out ← accept x out payload false
  | .detect => throw "empty_body"
  let result ← checked (Protocol.finish out.reply allowed x.credential.token)
  emit x (x.credential.token.take out.pending).toString
  check x
  return result

private def run (x : Exchange) (cfg : Config) (messages : Array Json) (maxTokens : Nat)
    (defs : Array Json) : Request Result := do
  check x
  let allowed ← checked (Protocol.toolNames defs)
  let (head, body) ← checked (requestBytes cfg messages maxTokens defs)
  let client ← Std.Async.TCP.Socket.Client.mk
  try
    check x
    waitFor x (client.native.connect (.v4 ⟨.ofParts 127 0 0 1, cfg.port⟩)) "connect_failed"
      (fun job => x.lastJob.set (some job))
    sendRequest x client head body
    receive x client allowed
  finally
    -- This also releases a pending read on a completely silent provider.
    -- Dropping the last reference then closes the underlying TCP connection.
    discard <| client.native.cancelRecv.toBaseIO

/-- Send exactly one chat request. Deltas run synchronously in order, including
    for a regular JSON reply. The caller must keep both callbacks nonblocking.
    No exception text, header, request, or upstream error body is logged. -/
def chat (cfg : Config) (messages : Array Json) (maxTokens : Nat)
    (isCancelled : IO Bool) (onDelta : String → IO Unit) (defs : Array Json := #[]) :
    IO Result := do
  if cfg.port == 0 || cfg.model.utf8ByteSize > 512 || cfg.model.trimAscii.isEmpty ||
      !validToken cfg.token ||
      cfg.timeoutMs == 0 || cfg.timeoutMs > 3600000 then
    return { status := .failed, error := "invalid_provider_config" }
  let x : Exchange := {
    lastJob := ← IO.mkRef none
    deadline := (← IO.monoMsNow) + cfg.timeoutMs, cancelled := isCancelled, onDelta
    dispatched := ← IO.mkRef false, usage := ← IO.mkRef none, credential := matcher cfg.token }
  unless ← reserve do return { status := .failed, error := "provider_busy" }
  let outcome ← try
    (run x cfg messages maxTokens defs).run.toBaseIO
  finally
    release (← x.lastJob.get)
  let .ok (.ok result) := outcome | do
    let dispatched ← x.dispatched.get
    let error := match outcome with
      | .ok (.error code) => code
      | _ => "transport_failed"
    let status : Status :=
      if error == "cancelled" then .stopped
      else if error == "timeout" then .timeout
      else if !dispatched || error.startsWith "http_" then .failed
      else .unknown
    return { status, dispatched, error, usage := ← x.usage.get }
  return result

end LeanRein.Provider
