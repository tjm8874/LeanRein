import LeanRein.Provider
import LeanRein.Ledger

namespace LeanRein.Agent
open Wire

private def capabilities (context : Json) : Array Json := Id.run do
  let .ok bindings := context.getObj? | return #[]
  if bindings.isEmpty then return #[]
  let keys := bindings.toList.map fun (k, _) => Json.str k
  let key := Json.mkObj [("type", .str "string"), ("enum", .arr keys.toArray)]
  let schema := Json.mkObj [("type", .str "object"), ("required", .arr #[.str "key"]),
    ("additionalProperties", .bool false), ("properties", Json.mkObj [("key", key)])]
  let spec := Json.mkObj [("name", .str "lookup_context"),
    ("description", .str "Look up a supplied value by key for this request."), ("parameters", schema)]
  return #[Json.mkObj [("type", .str "function"), ("function", spec)]]

/-- Values are readable only in the run that supplied them. No model-selected
    filesystem path, URL, program, SQL statement or server credential is a tool. -/
@[noinline] def lookup (context : Json) (call : Provider.ToolCall) : Except String (String × String) := do
  let j ← Provider.parseJson call.arguments
  exactFields j ["key"]
  let key ← j.getObjVal? "key" >>= Json.getStr?
  let v := (context.getObjVal? key >>= Json.getStr?).toOption
  unless Policy.permitted call.name v.isSome do throw "tool_denied"
  return (key, v.getD "")

private def followup (req : RunRequest) (r : Provider.Result) :
    Except String (List String × Array Json) := do
  if r.toolCalls.isEmpty then return ([], #[])
  let mut tools := #[]
  let mut results := #[]
  let mut keys := #[]
  for call in r.toolCalls do
    let (key, value) ← lookup req.context call
    let fn := Json.mkObj [("name", .str call.name), ("arguments", .str call.arguments)]
    tools := tools.push (Json.mkObj [("type", .str "function"), ("id", .str call.id), ("function", fn)])
    let content := (Json.mkObj [("value", .str value)]).compress
    results := results.push (Json.mkObj [("role", .str "tool"), ("tool_call_id", .str call.id),
                                         ("content", .str content)])
    keys := keys.push key
  let assistant := Json.mkObj [("role", .str "assistant"), ("content", .str r.text),
                               ("tool_calls", .arr tools)]
  return (keys.toList, #[assistant] ++ results)

@[noinline] def price (e : Store.Evidence) (p q : Nat) (lastExplicit : Option Nat) : Store.Evidence :=
  let candidate := Policy.tokenBill e.inputs e.outputs p q
  { e with bill := Policy.rateBill lastExplicit candidate, method := "rates" }

private def evidence (config : Config) (r : Provider.Result) : Store.Evidence := Id.run do
  let base : Store.Evidence := { sent := r.dispatched }
  let some usage := r.usage | return base
  let e := { base with inputs := usage.promptTokens, outputs := usage.completionTokens }
  -- Partial usage from an invalid or cut-off stream is insufficient for settlement.
  if r.status != .completed then return e
  if let some n := usage.costMicroUsd then return { e with bill := some n, method := "provider" }
  if let some (p, q) := config.rates then
    return price e p q r.lastExplicitCost
  return e

private def execute (h : Store.Handle) (id : String) (req : RunRequest) : IO Unit := do
  let mut messages := #[Json.mkObj [("role", .str "user"), ("content", .str req.prompt)]]
  let defs := capabilities req.context
  let count ← IO.mkRef (0, 0)
  let current ← IO.mkRef 0
  -- Text concatenates across tool iterations. Keep one additional matcher
  -- for the entire stream so a credential cannot straddle two model calls.
  let guard ← Provider.newGuard h.config.provider.token fun piece => do
    let (chunks, size) ← count.get
    let total := size + piece.utf8ByteSize
    if chunks ≥ 32768 || total > 4194304 then throw (IO.userError "run output bound")
    count.set (chunks + 1, total)
    Store.appendDelta h id (← current.get) piece
  for step in [1:h.config.maxSteps + 1] do
    unless ← Store.claim h id step do return
    current.set step
    let r ← Provider.chat h.config.provider messages h.config.maxTokens (Store.stopped h id step) guard.feed defs
    let e := evidence h.config r
    if r.status != .completed || r.finishReason == "length" then
      let reason := if r.status == .completed then "output_truncated"
                    else if r.error.isEmpty then "provider_failed" else r.error
      discard <| Store.finish h id step e reason []
      return
    let .ok (keys, more) := followup req r | do
      discard <| Store.finish h id step e "tool_denied" []
      return
    if keys.isEmpty then
      try guard.flush
      catch _ =>
        discard <| Store.finish h id step e "delta_callback_failed" []
        return
    unless ← Store.finish h id step e "" keys do return
    messages := messages ++ more

private def worker (h : Store.Handle) (id : String) (req : RunRequest) : IO Unit := do
  try execute h id req
  catch _ =>
    IO.eprintln "leanrein: worker failed, preserving unresolved reservations"
    Store.abort h id "failed" "worker_failed"

/-- Retain running task handles so dropping the HTTP connection cannot signal
    cancellation. Bound the number of workers even while cancelled peers drain. -/
def start (h : Store.Handle) (req : RunRequest) : IO Reply := do
  let (reply, issued) ← Store.submit h req
  if let some id := issued then
    let started ← h.workers.atomically do
      let live ← (← get).filterM fun (_,t) => do return !(← IO.hasFinished t)
      if live.length ≥ 2 * h.config.maxActive then return false
      let task ← IO.asTask (worker h id req) .dedicated
      set ((id,task) :: live)
      return true
    unless started do
      Store.abort h id "failed" "worker_unavailable"
      return ← Store.read h (Store.snapshot · id)
  return reply

end LeanRein.Agent
