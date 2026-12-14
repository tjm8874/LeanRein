/-! Incremental SSE decoder. Split on ASCII line endings *before* decoding
    UTF-8, so the transport can split a scalar at any byte. -/
namespace LeanRein.Provider.Sse

private def maxEvent : Nat := 512 * 1024

structure Reader where
  line : ByteArray := .empty
  data : Array String := #[]
  bytes : Nat := 0
  afterCR : Bool := false
  first : Bool := true
  done : Bool := false

private def consumeLine (r : Reader) (events : Array String) :
    Except String (Reader × Array String) := do
  let some line := String.fromUTF8? r.line | throw "invalid_utf8"
  let line := if r.first && line.startsWith '\uFEFF' then (line.drop 1).toString else line
  let r := { r with line := .empty, first := false }
  if line.isEmpty then
    let payload := String.intercalate "\n" r.data.toList
    let r := { r with data := #[], bytes := 0 }
    if payload.isEmpty then return (r, events)
    if payload.trimAscii == "[DONE]".toSlice then return ({ r with done := true }, events)
    return (r, events.push payload)
  if line.startsWith ':' then return (r, events)
  if r.done then throw "data_after_done"
  if line.startsWith "data:" || line == "data" then
    let field := line.drop 5
    let field := if field.startsWith ' ' then field.drop 1 else field
    if r.data.size >= 8192 then throw "event_too_large"
    return ({ r with data := r.data.push field.toString }, events)
  if line.startsWith "event:" && (line.drop 6).trimAscii == "error".toSlice then
    throw "provider_error"
  -- Ignore SSE metadata and extension fields, including id and retry. This
  -- client never reconnects or retries a dispatched model request.
  return (r, events)

def feed (reader : Reader) (bytes : ByteArray) : Except String (Reader × Array String) := do
  let mut r := reader
  let mut events := #[]
  for b in bytes do
    if r.afterCR then
      r := { r with afterCR := false }
      if b == 10 then continue
    if b == 13 || b == 10 then
      let (next, out) ← consumeLine r events
      r := { next with afterCR := b == 13 }
      events := out
    else
      if r.bytes >= maxEvent then throw "event_too_large"
      r := { r with line := r.line.push b, bytes := r.bytes + 1 }
  return (r, events)

def finish (r : Reader) : Except String Unit := do
  unless r.done && r.line.isEmpty && r.data.isEmpty do throw "truncated_sse"

end LeanRein.Provider.Sse
