import LeanRein.Policy
import LeanRein.ProviderTypes
import LeanRein.ProviderJson
import Wire.Printer

namespace LeanRein
open Wire

def version := "2.0.0"
def maxAmount := 1000000000000

structure Config where
  dir : System.FilePath
  port : UInt16
  provider : Provider.Config
  limit : Nat
  estimate : Nat
  maxTokens : Nat
  maxSteps : Nat
  maxActive : Nat
  rates : Option (Nat × Nat)

def atom (s : String) (maxBytes := 128) : Bool :=
  !s.isEmpty && s.utf8ByteSize ≤ maxBytes &&
    s.toList.all fun c => c.isAlphanum || ['-', '_', '.', ':'].contains c

private def decimal (s : String) (max : Nat) : Except String Nat := do
  if s.length > 16 then throw "out of range"
  let some n := s.toNat? | throw "unsigned decimal expected"
  if n > max then throw "out of range"
  return n

def cli (args : List String) (providerToken : String) : Except String Config := do
  let names := ["--state", "--port", "--provider-port", "--model", "--budget-micro-usd",
    "--reserve-micro-usd", "--max-tokens", "--max-steps", "--timeout-ms", "--max-active",
    "--input-micro-usd-per-ktok", "--output-micro-usd-per-ktok"]
  let mut options : List (String × String) := []
  if args.length % 2 != 0 || args.length > 2 * names.length then throw "expected option/value pairs"
  for i in [:args.length / 2] do
    let k := args[2 * i]?.getD ""
    let v := args[2 * i + 1]?.getD ""
    if !names.contains k || (options.lookup k).isSome || v.isEmpty || v.startsWith "--" then
      throw "unknown, repeated or empty option"
    options := (k,v) :: options
  let need (k : String) := match options.lookup k with | some v => Except.ok v | none => Except.error s!"missing {k}"
  let optional (k : String) (d hi : Nat) := decimal ((options.lookup k).getD (toString d)) hi
  let dir ← need "--state"
  let model ← need "--model"
  if model.utf8ByteSize > 256 || model.toList.any (fun c => c.toNat < 33 || c.toNat > 126) then
    throw "invalid model"
  if providerToken.utf8ByteSize > 4096 || providerToken.toList.any (fun c => c.toNat < 33 || c.toNat > 126) then
    throw "invalid provider token"
  let port ← optional "--port" 8080 65535
  let upstream ← decimal (← need "--provider-port") 65535
  let limit ← decimal (← need "--budget-micro-usd") maxAmount
  let estimate ← decimal (← need "--reserve-micro-usd") maxAmount
  let maxTokens ← optional "--max-tokens" 512 1048576
  let maxSteps ← optional "--max-steps" 4 8
  let maxActive ← optional "--max-active" 4 16
  let timeoutMs ← optional "--timeout-ms" 120000 3600000
  if [upstream,limit,estimate,maxTokens,maxSteps,maxActive,timeoutMs].contains 0 || upstream == port then
    throw "expected positive values and separate ports"
  let rates ← match options.lookup "--input-micro-usd-per-ktok", options.lookup "--output-micro-usd-per-ktok" with
    | none, none => pure none
    | some x, some y => pure (some (← decimal x maxAmount, ← decimal y maxAmount))
    | _, _ => throw "supply both token rates or neither"
  return { dir, port := port.toUInt16, limit, estimate, maxTokens, maxSteps, maxActive, rates
           provider := { port := upstream.toUInt16, model, token := providerToken, timeoutMs } }

structure RunRequest where
  key : String
  prompt : String
  context : Json

def exactFields (j : Json) (fields : List String) : Except String Unit := do
  let obj ← j.getObj?
  for (k, _) in obj.toList do
    if !fields.contains k then throw "unknown field"

def parseRun (j : Json) : Except String RunRequest := do
  exactFields j ["idempotency_key", "prompt", "context"]
  let key ← j.getObjVal? "idempotency_key" >>= Json.getStr?
  let prompt ← j.getObjVal? "prompt" >>= Json.getStr?
  if !atom key || prompt.trimAscii.isEmpty || prompt.utf8ByteSize > 32768 then throw "invalid run"
  let context := (j.getObjVal? "context").toOption.getD (Json.mkObj [])
  let obj ← context.getObj?
  if obj.size > 32 then throw "too many context entries"
  for (k,v) in obj.toList do
    if !atom k 64 || (← v.getStr?).utf8ByteSize > 8192 then throw "invalid context"
  return { key, prompt, context }

structure Reconciliation where
  cost : Nat
  reference : String

def parseReconciliation (j : Json) : Except String Reconciliation := do
  exactFields j ["cost_micro_usd","reference"]
  let cost ← j.getObjVal? "cost_micro_usd" >>= Json.getNat?
  let reference ← j.getObjVal? "reference" >>= Json.getStr?
  if cost > maxAmount || !atom reference then throw "invalid reconciliation"
  return { cost, reference }

def Policy.Budget.json (b : Policy.Budget) : Json :=
  Json.mkObj [("limit_micro_usd", .num b.limit), ("spent_micro_usd", .num b.spent),
              ("reserved_micro_usd", .num b.held), ("available_micro_usd", .num b.available),
              ("over_limit_micro_usd", .num b.debt)]

inductive Code where
  | ok | accepted | missing | conflict | busy
  deriving BEq

structure Reply where
  code : Code
  payload : Json

def failure (code : Code) (message : String) : Reply :=
  ⟨code, Json.mkObj [("error", .str message)]⟩

end LeanRein
