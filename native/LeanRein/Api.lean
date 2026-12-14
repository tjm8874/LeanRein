import LeanRein.Agent
import Std.Http.Server

namespace LeanRein.Api
open Std Async Http Server Wire

structure Service where
  store : Store.Handle
  token : String
  operatorToken : String

abbrev ResponseM := ContextAsync (Response Body.Any)

private def respond (status : Status) (j : Json) : ResponseM :=
  ((Response.new.status status).header! "Cache-Control" "no-store").json j.compress

private def error (status : Status) (code : String) : ResponseM :=
  respond status (Json.mkObj [("error", .str code)])

private def render (reply : Reply) : ResponseM :=
  respond (match reply.code with
    | .ok => .ok
    | .accepted => .accepted
    | .missing => .notFound
    | .conflict => .conflict
    | .busy => .tooManyRequests) reply.payload

private def index? (s : String) : Option Nat := do
  guard (s.length ≤ 16)
  let n ← s.toNat?
  guard (n ≤ 9007199254740991)
  return n

private def listQuery (s : String) : Option (Nat × Bool) := do
  let mut before := none
  let mut pending := false
  if !s.isEmpty then
    for item in s.splitOn "&" do
      match item.splitOn "=" with
      | ["before", v] =>
        guard before.isNone
        before := some (← index? v)
      | ["pending", "1"] =>
        guard (!pending)
        pending := true
      | _ => none
  return (before.getD 9007199254740991, pending)

private def list (h : Store.Handle) (query : String) : ResponseM := do
  let some (before, pending) := listQuery query | return ← error .badRequest "invalid_query"
  respond .ok (← Store.read h (Store.listRuns · before pending))

private def stream (h : Store.Handle) (id : String) (headers : Headers) : ResponseM := do
  let values := (headers.getAll? (.mk "last-event-id")).getD #[]
  if values.size > 1 then return ← error .badRequest "invalid_cursor"
  let some start := index? ((values[0]?.map toString).getD "0")
    | return ← error .badRequest "invalid_cursor"
  let last ← Store.read h (Store.cursorLimit · id)
  if last == 0 then return ← error .notFound "unknown_run"
  if start > last then return ← error .conflict "future_cursor"
  let builder := ((Response.ok.header! "Content-Type" "text/event-stream; charset=utf-8").header!
    "Cache-Control" "no-store").header! "X-Accel-Buffering" "no"
  builder.stream fun channel => do
    let mut cursor := start
    let mut idle := 0
    repeat
      if ← channel.isClosed then break
      let page ← Store.read h (Store.events · id cursor)
      if !page.body.isEmpty then
        channel.send (Chunk.ofByteArray page.body.toUTF8)
        cursor := page.cursor
        idle := 0
      if page.done then break
      if page.body.isEmpty then
        idle := idle + 1
        if idle ≥ 250 then
          channel.send (Chunk.ofByteArray ": heartbeat\n\n".toUTF8)
          idle := 0
        Async.sleep 20

private def posted (h : Store.Handle) (path : List String) (body : Json) : ResponseM := do
  match path with
  | ["", "api", "v2", "runs"] =>
    let .ok req := parseRun body | return ← error .badRequest "invalid_run"
    render (← Agent.start h req)
  | ["", "api", "v2", "runs", id, "cancel"] =>
    let .ok _ := exactFields body [] | return ← error .badRequest "invalid_cancel"
    render (← Store.cancel h id)
  | ["", "api", "v2", "runs", id, "reconcile"] =>
    let .ok receipt := parseReconciliation body | return ← error .badRequest "invalid_receipt"
    render (← Store.reconcile h id receipt)
  | _ => error .notFound "unknown_route"

private def describe (c : LeanRein.Config) : Json :=
  let rates := match c.rates with
    | some (p,q) => Json.mkObj [("input_micro_usd_per_ktok", .num p), ("output_micro_usd_per_ktok", .num q)]
    | none => Json.null
  Json.mkObj [("version", .str version), ("model", .str c.provider.model),
    ("max_tokens", .num c.maxTokens), ("max_steps", .num c.maxSteps), ("max_active", .num c.maxActive),
    ("timeout_ms", .num c.provider.timeoutMs), ("reserve_micro_usd", .num c.estimate),
    ("rates", rates), ("tools", .arr #[.str "lookup_context"])]

private def route (svc : Service) (req : Request Body.Stream) : ResponseM := do
  let headers := req.line.headers
  let uri := toString req.line.uri
  if req.line.method == .get && uri == "/healthz" then
    return ← respond .ok (Json.mkObj [("version", .str version)])
  let some #[value] := headers.getAll? (.mk "authorization")
    | return ← error .unauthorized "bearer_required"
  let auth := toString value
  let path := uri.splitOn "/"
  let privileged := match path with
    | ["", "api", "v2", "runs", _, "reconcile"] => true
    | _ => false
  let api := auth == "Bearer " ++ svc.token
  let admin := auth == "Bearer " ++ svc.operatorToken
  if !api && !admin then return ← error .unauthorized "bearer_required"
  if privileged != admin then return ← error .forbidden "wrong_role"
  let h := svc.store
  match req.line.method, path with
  | .get, ["", "api", "v2"] => respond .ok (describe h.config)
  | .get, ["", "api", "v2", "budget"] =>
    let b ← Store.read h (Store.budget · h.config.limit)
    respond .ok b.json
  | .get, ["", "api", "v2", part] =>
    match part.splitOn "?" with
    | ["runs"] => list h ""
    | ["runs", query] => list h query
    | _ => error .notFound "unknown_route"
  | .get, ["", "api", "v2", "runs", id] => render (← Store.read h (Store.snapshot · id))
  | .get, ["", "api", "v2", "runs", id, "events"] => stream h id headers
  | .post, _ =>
    let some #[ct] := headers.getAll? (.mk "content-type")
      | return ← error .unsupportedMediaType "expected_json"
    unless ((toString ct).splitOn ";").head?.map (fun x => x.trimAscii.toString.toLower) == some "application/json" do
      return ← error .unsupportedMediaType "expected_json"
    let text : String ← try req.body.readAll (maximumSize := some 131072)
                        catch _ => return ← error .badRequest "invalid_body"
    let .ok body := Provider.parseJson text | return ← error .badRequest "invalid_json"
    posted h path body
  | _, _ => error .notFound "unknown_route"

instance : Handler Service where
  ResponseBody := Body.Any
  onRequest svc req := do
    try route svc req
    catch _ =>
      IO.eprintln "leanrein: request failed"
      error .internalServerError "request_failed"

def serve (svc : Service) : IO Unit := Async.block do
  let addr : Net.SocketAddress := .v4 ⟨.ofParts 127 0 0 1, svc.store.config.port⟩
  let srv ← Server.serve addr svc { maxConnections := 64, maxBodySize := 131072, maxHeaderBytes := 16384 }
  let some bound := srv.localAddr | throw (IO.userError "missing local address")
  if bound.port == svc.store.config.provider.port then
    srv.shutdown
    throw (IO.userError "port collision")
  IO.println s!"LISTEN 127.0.0.1:{bound.port}"
  (← IO.getStdout).flush
  srv.waitShutdown

end LeanRein.Api
