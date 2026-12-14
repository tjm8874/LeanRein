/- Public contract for the local OpenAI-compatible transport. -/
namespace LeanRein.Provider

/-- Only the operator supplies this configuration. The destination is always IPv4
    loopback. In particular, configuration has no user-selectable URL or headers. -/
structure Config where
  port : UInt16
  model : String
  token : String := ""
  timeoutMs : Nat := 120000

structure Usage where
  promptTokens : Nat
  completionTokens : Nat
  costMicroUsd : Option Nat := none
  deriving BEq, Repr

/-- A complete function call. Arguments have been checked to be a JSON object.
    The application still needs to authorize the name and validate the schema. -/
structure ToolCall where
  id : String
  name : String
  arguments : String
  deriving BEq, Repr

/-- `unknown` means dispatch may have succeeded but the reply could not be
    verified. Neither `stopped` nor `timeout` rules out billable work. -/
inductive Status where
  | completed
  | stopped
  | timeout
  | failed
  | unknown
  deriving BEq, Repr

structure Result where
  status : Status
  text : String := ""
  toolCalls : Array ToolCall := #[]
  /-- Final counters on success. On interruption they are only the last
      observation and must not be treated as a final bill. -/
  usage : Option Usage := none
  /-- Cumulative lower bound for this reply only. Never a final bill by itself. -/
  lastExplicitCost : Option Nat := none
  /-- True once we have attempted any write, even if that write fails. -/
  dispatched : Bool := false
  /-- Stable diagnostic code. Never contains response bodies or exception text. -/
  error : String := ""
  finishReason : String := ""

end LeanRein.Provider
