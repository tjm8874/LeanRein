import LeanRein.ProviderJson
import LeanRein.ProviderTypes
import Wire.Printer

/-! OpenAI-compatible chat payloads. Only a completed, coherent, single-choice
    message may expose tool calls. Parsing never authorizes or executes them. -/
namespace LeanRein.Provider.Protocol
open Wire

private def maxText := 4 * 1024 * 1024
private def maxCalls := 16
private def maxArgs := 64 * 1024
private def maxCost := 9007199254740991

private def natField (j : Json) (key : String) : Except String Nat := do
  let .ok n := (j.getObjValD key).getNat? | throw "invalid_usage"
  return n

/-- Exact nonnegative USD decimal to microdollars, rounded to nearest with
    ties up. An explicit zero is distinct from a missing cost. -/
private def microUsd (cost : Json) : Except String Nat := do
  let .num n := cost | throw "invalid_usage"
  if n.mantissa < 0 || n.exponent > 192 then throw "invalid_usage"
  let denom := 10 ^ n.exponent
  return (n.mantissa.toNat * 1000000 + denom / 2) / denom

private def readUsage (j : Json) (previous : Option Usage) : Except String (Option Usage) := do
  let u := j.getObjValD "usage"
  if u.isNull then return previous
  let promptTokens ← natField u "prompt_tokens"
  let completionTokens ← natField u "completion_tokens"
  if promptTokens > 2147483647 || completionTokens > 2147483647 then throw "invalid_usage"
  if (u.getObjVal? "total_tokens").toOption.isSome then
    if (← natField u "total_tokens") != promptTokens + completionTokens then throw "invalid_usage"
  let details := u.getObjValD "prompt_tokens_details"
  unless (details.getObjValD "cached_tokens").isNull do
    if (← natField details "cached_tokens") > promptTokens then throw "invalid_usage"
  let mut costMicroUsd := none
  if !(u.getObjValD "cost").isNull then costMicroUsd := some (← microUsd (u.getObjValD "cost"))
  if !(u.getObjValD "cost_micro_usd").isNull then
    let raw ← natField u "cost_micro_usd"
    if costMicroUsd.any (· != raw) then throw "invalid_usage"
    costMicroUsd := some raw
  if costMicroUsd.any (· > maxCost) then throw "invalid_usage"
  if let some old := previous then
    if promptTokens < old.promptTokens || completionTokens < old.completionTokens then
      throw "invalid_usage"
  return some { promptTokens, completionTokens, costMicroUsd }

private def strField (j : Json) (key : String) : Except String String := do
  match j.getObjValD key with
  | .str s => return s
  | .null => return ""
  | _ => throw "invalid_message"

private def checkName (name : String) : Bool :=
  !name.isEmpty && name.utf8ByteSize <= 64 &&
    name.all (fun c => c.isAlphanum || c == '_' || c == '-')

def toolNames (defs : Array Json) : Except String (Array String) := do
  if defs.size > maxCalls then throw "invalid_tools"
  let mut names := #[]
  for d in defs do
    let name ← strField (d.getObjValD "function") "name"
    if d.getObjValD "type" != .str "function" || !checkName name || names.contains name then
      throw "invalid_tools"
    names := names.push name
  return names

private def appendCalls (calls : Array ToolCall) (input : Json) (stream : Bool) :
    Except String (Array ToolCall) := do
  if input.isNull then return calls
  let .arr items := input | throw "invalid_tool_calls"
  if items.size > maxCalls then throw "invalid_tool_calls"
  let mut out := calls
  let mut seen := #[]
  for item in items, pos in [:items.size] do
    let declared := item.getObjValD "index"
    let index ← if !stream && declared.isNull then pure pos
      else declared.getNat?.mapError (fun _ => "invalid_tool_index")
    if index > out.size || index >= maxCalls || (!stream && pos != index) || seen.contains index then
      throw "invalid_tool_index"
    seen := seen.push index
    let kind := item.getObjValD "type"
    if !kind.isNull && kind != .str "function" then throw "unsupported_tool_type"
    let id ← strField item "id"
    let f := item.getObjValD "function"
    if !f.isNull && f.getObj?.toOption.isNone then throw "invalid_tool_calls"
    let prior := out[index]?.getD { id := "", name := "", arguments := "" }
    if !id.isEmpty && !prior.id.isEmpty && id != prior.id then throw "invalid_tool_id"
    let id := if id.isEmpty then prior.id else id
    let name := prior.name ++ (← strField f "name")
    let arguments := prior.arguments ++ (← strField f "arguments")
    if id.utf8ByteSize > 256 || name.utf8ByteSize > 64 || arguments.utf8ByteSize > maxArgs then
      throw "tool_too_large"
    let call := { id, name, arguments : ToolCall }
    out := if index == out.size then out.push call else out.setIfInBounds index call
  return out

structure Reply where
  parts : Array String := #[]
  bytes : Nat := 0
  calls : Array ToolCall := #[]
  usage : Option Usage := none
  /-- Lower bound for later reports, never a substitute for a missing final bill. -/
  lastExplicitCost : Option Nat := none
  usageCurrent : Bool := false
  finishReason : String := ""
  sawChoice : Bool := false

/-- Accept usage-only stream events after the last choice, and reject content
    fragments once a finish reason has been received. -/
def ingest (s : Reply) (payload : String) (stream : Bool) : Except String (Reply × String) := do
  let j ← parseJson payload
  if !(j.getObjValD "error").isNull then throw "provider_error"
  let usage ← readUsage j s.usage
  let price := usage.bind (·.costMicroUsd)
  if s.lastExplicitCost.any (fun old => price.any (· < old)) then throw "invalid_usage"
  let lastExplicitCost := price.orElse fun _ => s.lastExplicitCost
  let choices := j.getObjValD "choices"
  if stream && !(j.getObjValD "usage").isNull && (choices == .arr #[] || choices.isNull) then
    return ({ s with usage, lastExplicitCost, usageCurrent := true }, "")
  let .arr #[choice] := choices | throw "invalid_choices"
  let index := choice.getObjValD "index"
  if !index.isNull && index != .num 0 then throw "invalid_choice_index"
  unless s.finishReason.isEmpty do throw "data_after_finish"
  let finishReason ← strField choice "finish_reason"
  unless #["", "stop", "length", "tool_calls", "content_filter"].contains finishReason do
    throw "invalid_finish_reason"
  let raw := choice.getObjValD (if stream then "delta" else "message")
  -- Some compatible servers send null or omit delta on the final metadata
  -- record. Accept this only after a real choice and only with a finish reason.
  let metadata := stream && s.sawChoice && raw.isNull && !finishReason.isEmpty &&
    (choice.getObjValD "message").isNull
  let msg := if metadata then Json.mkObj [] else raw
  if msg.getObj?.toOption.isNone then throw "invalid_message"
  let role := msg.getObjValD "role"
  if !role.isNull && role != .str "assistant" then throw "invalid_role"
  if !(msg.getObjValD "function_call").isNull then throw "unsupported_tool_type"
  let delta ← strField msg "content"
  let bytes := s.bytes + delta.utf8ByteSize
  if bytes > maxText then throw "output_too_large"
  let tools := msg.getObjValD "tool_calls"
  let calls ← appendCalls s.calls tools stream
  -- A counter sent before later generated output is only a partial receipt.
  -- Empty deltas (e.g. a separate final finish_reason) do not invalidate it.
  let generated := !delta.isEmpty || (!tools.isNull && tools != .arr #[]) ||
    ["reasoning", "reasoning_content"].any (fun k =>
      let v := msg.getObjValD k
      !v.isNull && v != .str "")
  let usageCurrent := !(j.getObjValD "usage").isNull || (s.usageCurrent && !generated)
  let parts := if delta.isEmpty then s.parts else s.parts.push delta
  return ({ parts, bytes, calls, usage, lastExplicitCost, usageCurrent, finishReason, sawChoice := true }, delta)

def finish (s : Reply) (allowed : Array String) (token : String) : Except String Result := do
  unless s.sawChoice do throw "missing_choice"
  if s.finishReason.isEmpty then throw "missing_finish_reason"
  if s.finishReason == "content_filter" then throw "content_filtered"
  if s.calls.isEmpty then
    if s.finishReason == "tool_calls" || s.bytes == 0 then throw "empty_message"
  else
    unless s.finishReason == "tool_calls" do throw "unfinished_tool_call"
  let mut ids := #[]
  for call in s.calls do
    if call.id.isEmpty || ids.contains call.id ||
        !call.id.all (fun c => '!' <= c && c <= '~') then throw "invalid_tool_id"
    ids := ids.push call.id
    unless allowed.contains call.name do throw "unexpected_tool"
    let .ok (.obj args) := parseJson call.arguments | throw "invalid_tool_arguments"
    if !token.isEmpty && (call.id.contains token || call.name.contains token ||
        call.arguments.contains token || (Json.obj args).compress.contains token) then
      throw "credential_echo"
  return { status := .completed, dispatched := true, text := String.join s.parts.toList,
           toolCalls := s.calls, usage := if s.usageCurrent then s.usage else none,
           lastExplicitCost := s.lastExplicitCost, finishReason := s.finishReason }

end LeanRein.Provider.Protocol
