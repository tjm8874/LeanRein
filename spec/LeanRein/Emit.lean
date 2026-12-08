/-
  LeanRein v0.9.5 — Emit
  Deterministic Self-Documented JSON emitter & drift checker for
  `config/default.leanrein.json` directly from `LeanRein.ConfigSchema`.
-/
import LeanRein.ConfigSchema

namespace LeanRein.Emit

open LeanRein.ConfigSchema

private def escapeJsonString (s : String) : String :=
  s.foldl (fun acc c =>
    match c with
    | '"'  => acc ++ "\\\""
    | '\\' => acc ++ "\\\\"
    | '\n' => acc ++ "\\n"
    | '\r' => acc ++ "\\r"
    | '\t' => acc ++ "\\t"
    | _    => acc.push c
  ) ""

private def renderJsonVal : JsonVal → String
  | .str s => "\"" ++ escapeJsonString s ++ "\""
  | .nat n => toString n

private def renderLeaf (leaf : ConfigLeaf) (isLast : Bool) : String :=
  let comma := if isLast then "" else ","
  "    \"" ++ escapeJsonString leaf.key ++ "\": {\n" ++
  "      \"Description\": \"" ++ escapeJsonString leaf.description ++ "\",\n" ++
  "      \"Range\": \"" ++ escapeJsonString leaf.range ++ "\",\n" ++
  "      \"Default\": " ++ renderJsonVal leaf.defaultVal ++ ",\n" ++
  "      \"Setting\": " ++ renderJsonVal leaf.settingVal ++ "\n" ++
  "    }" ++ comma

private def orderedSections (leaves : List ConfigLeaf) : List String :=
  leaves.foldl (fun acc l =>
    if acc.contains l.sectionName then acc else acc ++ [l.sectionName]
  ) []

private def mapWithIsLast {α β : Type} (xs : List α) (f : α → Bool → β) : List β :=
  match xs with
  | []      => []
  | [x]     => [f x true]
  | x :: rs => f x false :: mapWithIsLast rs f

def renderCanonicalJson : String :=
  let secs := orderedSections canonicalLeaves
  let renderedSecs := secs.map (fun sec =>
    let secLeaves := canonicalLeaves.filter (fun l => l.sectionName == sec)
    let renderedLeaves := mapWithIsLast secLeaves renderLeaf
    "  \"" ++ escapeJsonString sec ++ "\": {\n" ++
    String.intercalate "\n" renderedLeaves ++ "\n" ++
    "  },"
  )
  "{\n  \"schema_version\": \"0.9.5\",\n" ++
  String.intercalate "\n" renderedSecs ++
  "\n  \"extensions\": {}\n}\n"

end LeanRein.Emit

def main (args : List String) : IO UInt32 := do
  let expected := LeanRein.Emit.renderCanonicalJson
  match args with
  | ["--emit", outPath] =>
    IO.FS.writeFile outPath expected
    IO.println s!"[leanrein-gen] emitted {outPath} ({LeanRein.ConfigSchema.canonicalLeaves.length} 4-field leaves)"
    return 0
  | ["--check", targetPath] =>
    let actual ← IO.FS.readFile targetPath
    if actual == expected then
      IO.println s!"[leanrein-gen] OK: {targetPath} matches LeanRein.ConfigSchema SSOT ({LeanRein.ConfigSchema.canonicalLeaves.length} leaves)"
      return 0
    else
      IO.eprintln s!"[leanrein-gen] DRIFT DETECTED in {targetPath}; re-run `lake exe leanrein-gen --emit {targetPath}`"
      return 1
  | ["--stdout"] =>
    IO.print expected
    return 0
  | _ =>
    IO.eprintln "Usage: leanrein-gen (--emit <path> | --check <path> | --stdout)"
    return 2
