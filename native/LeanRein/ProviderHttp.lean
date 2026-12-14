import Std.Http.Protocol.H1

/-! A single, non-redirecting response. HTTP line and trailer parsers run only on
    complete framing units, so segment boundaries (even inside extensions or
    CRLF) cannot be mistaken for syntax errors. Payloads are never line decoded
    here: SSE and JSON operate on the exact dechunked bytes. -/
namespace LeanRein.Provider.Http
open Std.Http.Protocol.H1

def maxBody : Nat := 8 * 1024 * 1024
def maxWire : Nat := 2 * maxBody

private def limits : Config := {
  maxMessages := 1, enableKeepAlive := false, maxHeaderBytes := 32768
  maxChunkLineLength := 4096, maxChunkSize := maxBody, maxBodySize := maxBody
}

inductive Format where
  | sse
  | json
  | detect
  deriving BEq

inductive Phase where
  | head
  | fixed (remaining : Nat)
  | closeDelimited
  | chunkSize
  | chunk (remaining : Nat)
  | chunkCR
  | chunkLF
  | trailers
  | complete
  deriving BEq

structure Reader where
  phase : Phase := .head
  format : Format := .detect
  framing : ByteArray := .empty
  total : Nat := 0
  bodySize : Nat := 0

private def headerFormat (headers : Std.Http.Headers) : Except String Format := do
  if let some xs := headers.getAll? .contentEncoding then
    unless xs.size == 1 && xs.all (·.is "identity") do throw "unsupported_encoding"
  if let some xs := headers.getAll? .transferEncoding then
    unless xs.size == 1 && xs.all (·.is "chunked") do throw "unsupported_encoding"
  match headers.getAll? .contentType with
  | none => return .detect
  | some #[value] =>
    let mime := (value.value.takeWhile (· != ';')).trimAscii.toString.toLower
    if mime == "text/event-stream" then return .sse
    if mime == "application/json" || mime.endsWith "+json" then return .json
    throw "unsupported_media"
  | _ => throw "bad_headers"

private def parseHead (bytes : ByteArray) : Except String (Format × Phase) := do
  let client : Machine .sending := { config := limits, reader := { state := .needStartLine } }
  let m := (client.feed bytes).processRead
  if m.failed || m.reader.remainingBytes != 0 then throw "bad_headers"
  let head : Std.Http.Response.Head := m.reader.messageHead
  let code := head.status.toCode.toNat
  unless code == 200 do
    if code < 200 then throw "bad_headers"
    throw s!"http_{code}"
  let format ← headerFormat head.headers
  match m.reader.state with
  | .readBody (.fixed n) => return (format, .fixed n)
  | .readBody .chunkedSize => return (format, .chunkSize)
  | .readBody .closeDelimited => return (format, .closeDelimited)
  | _ => throw "empty_body"

private def lineEnd (s : ByteArray) : Bool :=
  s.size ≥ 2 && s[s.size - 2]? == some 13 && s[s.size - 1]? == some 10

private def blankLine (s : ByteArray) : Bool :=
  lineEnd s && s.size ≥ 4 && s[s.size - 4]? == some 13 && s[s.size - 3]? == some 10

private def frame (r : Reader) (b : UInt8) : Except String Reader := do
  match r.phase with
  | .head =>
    let bs := r.framing.push b
    if bs.size > limits.maxHeaderBytes then throw "headers_too_large"
    unless b == 10 && blankLine bs do return { r with framing := bs }
    let (format, phase) ← parseHead bs
    return { r with phase, format, framing := .empty }
  | .chunkSize =>
    let bs := r.framing.push b
    if bs.size > limits.maxChunkLineLength then throw "chunk_line_too_large"
    unless b == 10 && lineEnd bs do return { r with framing := bs }
    let .ok (n, _) := Std.Internal.Parsec.ByteArray.Parser.run (parseChunkSize limits) bs
      | throw "bad_chunk_size"
    if r.bodySize + n > maxBody then throw "body_too_large"
    return { r with phase := if n == 0 then .trailers else .chunk n, framing := .empty }
  | .chunkCR =>
    unless b == 13 do throw "bad_chunk_crlf"
    return { r with phase := .chunkLF }
  | .chunkLF =>
    unless b == 10 do throw "bad_chunk_crlf"
    return { r with phase := .chunkSize }
  | .trailers =>
    let bs := r.framing.push b
    if bs.size > limits.maxHeaderBytes then throw "trailers_too_large"
    unless b == 10 && (blankLine bs || (bs.size == 2 && lineEnd bs)) do
      return { r with framing := bs }
    let .ok _ := Std.Internal.Parsec.ByteArray.Parser.run (parseLastChunkBody limits) bs
      | throw "bad_trailers"
    return { r with phase := .complete, framing := .empty }
  | _ => throw "unexpected_bytes"

/-- Each step consumes at least one byte. An HTTP chunk may span any number of
    TCP reads. Conversely, one read may contain several HTTP chunks. -/
def feed (reader : Reader) (bytes : ByteArray) : Except String (Reader × ByteArray) := do
  let total := reader.total + bytes.size
  if total > maxWire then throw "response_too_large"
  let mut r := { reader with total }
  let mut out := ByteArray.empty
  let mut pos := 0
  for _ in [:bytes.size] do
    if pos == bytes.size then break
    match r.phase with
    | .fixed _ | .chunk _ | .closeDelimited =>
      let available := bytes.size - pos
      let count := match r.phase with
        | .fixed n | .chunk n => min n available
        | _ => available
      if count == 0 then throw "bad_framing"
      let bodySize := r.bodySize + count
      if bodySize > maxBody then throw "body_too_large"
      out := bytes.copySlice pos out out.size count false
      pos := pos + count
      let phase := match r.phase with
        | .fixed n => if count == n then .complete else .fixed (n - count)
        | .chunk n => if count == n then .chunkCR else .chunk (n - count)
        | _ => .closeDelimited
      r := { r with phase, bodySize }
    | _ =>
      let some b := bytes[pos]? | throw "bad_framing"
      r ← frame r b
      pos := pos + 1
  return (r, out)

def eof (r : Reader) : Except String Unit := do
  unless r.phase == .complete || r.phase == .closeDelimited do throw "truncated_http"

end LeanRein.Provider.Http
