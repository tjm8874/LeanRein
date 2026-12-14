import Wire.Parser

namespace LeanRein.Provider

/-- Limit the work and recursion of the shared JSON parser before constructing
    values. In particular a short exponent can imply an enormous power of ten.
    Never propagate a parser diagnostic containing untrusted input. Wire.Json
    validates the actual grammar and rejects duplicate object keys. -/
def parseJson (s : String) : Except String Wire.Json := do
  if s.utf8ByteSize > 8 * 1024 * 1024 then throw "json_too_large"
  let mut quoted := false
  let mut escaped := false
  let mut depth := 0
  let mut fields := 0
  let mut width := 0
  let mut inExponent := false
  let mut exponent := 0
  for c in s do
    if quoted then
      if escaped then escaped := false
      else if c == '\\' then escaped := true
      else if c == '"' then quoted := false
      continue
    if c.isDigit || c == '-' ||
        (width != 0 && (c == '+' || c == '.' || c == 'E' || c == 'e')) then
      width := width + 1
      if width > 96 then throw "json_number_too_large"
      if c == 'E' || c == 'e' then inExponent := true
      if inExponent && c.isDigit then
        exponent := 10 * exponent + (c.toNat - '0'.toNat)
        if exponent > 96 then throw "json_number_too_large"
      continue
    width := 0
    inExponent := false
    exponent := 0
    if c == '"' then quoted := true
    if c == '{' || c == '[' then
      depth := depth + 1
      if depth > 64 then throw "json_too_deep"
    if c == '}' || c == ']' then depth := depth - 1
    if c == ',' || c == ':' then
      fields := fields + 1
      if fields > 262144 then throw "json_too_many_fields"
  (Wire.Json.parse s).mapError (fun _ => "invalid_json")

end LeanRein.Provider
