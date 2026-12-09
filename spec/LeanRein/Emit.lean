/-
  LeanRein v0.9.5 — Emit
  Deterministic Self-Documented JSON emitter & drift checker for:
  1. `config/default.leanrein.json` from `LeanRein.ConfigSchema`, and
  2. `config/oracle_vectors.leanrein.json` exhaustive Lean-to-Go oracle table
     (480 risk vectors + ceiling lattice + 2-axis egress dispatch table, #23).
-/
import LeanRein.ConfigSchema
import LeanRein.ApprovalAcl
import LeanRein.CapabilityRouter

namespace LeanRein.Emit

open LeanRein.ConfigSchema
open LeanRein.ApprovalAcl
open LeanRein.CapabilityRouter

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

private def renderBool (b : Bool) : String :=
  if b then "true" else "false"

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

private def infToWire : InferenceEgress → String
  | .loopbackOnly   => "loopback_only"
  | .trustedLanOnly => "trusted_lan_only"
  | .cloudAllowed   => "cloud_allowed"

private def chanToWire : ChannelEgress → String
  | .none        => "none"
  | .allowlisted => "allowlisted"
  | .standard    => "standard"

private def allInf : List InferenceEgress := [.loopbackOnly, .trustedLanOnly, .cloudAllowed]
private def allChan : List ChannelEgress := [.none, .allowlisted, .standard]
private def allBools : List Bool := [false, true]

def renderOracleVectorsJson : String :=
  let riskRows : List String := Id.run do
    let mut acc : List String := []
    for scope in allActionScopes do
      for eff in allSideEffects do
        for taint in allTaintClasses do
          for iso in allBools do
            for sens in allBools do
              let bps := computeRiskBps scope eff taint iso sens
              let autoOk := decide (bps < 2500)
              let bioReq := decide (bps ≥ 7500)
              let pbOk := canAutoApproveViaPlaybook true taint scope
              let row :=
                "    {\"scope\":\"" ++ scope.toWire ++
                "\",\"effect\":\"" ++ eff.toWire ++
                "\",\"taint\":\"" ++ taint.toWire ++
                "\",\"isolated\":" ++ renderBool iso ++
                ",\"sensitive\":" ++ renderBool sens ++
                ",\"risk_bps\":" ++ toString bps ++
                ",\"auto_allow\":" ++ renderBool autoOk ++
                ",\"requires_biometric\":" ++ renderBool bioReq ++
                ",\"playbook_allowed\":" ++ renderBool pbOk ++ "}"
              acc := acc ++ [row]
    return acc

  let egressRows : List String := Id.run do
    let mut acc : List String := []
    for inf in allInf do
      for ch in allChan do
        for en in allBools do
          for cons in allBools do
            let ok := canDispatchPeer inf ch .externalCloud en cons
            let row :=
              "    {\"inference_egress\":\"" ++ infToWire inf ++
              "\",\"channel_egress\":\"" ++ chanToWire ch ++
              "\",\"connector_enabled\":" ++ renderBool en ++
              ",\"all_consented\":" ++ renderBool cons ++
              ",\"external_cloud_allowed\":" ++ renderBool ok ++ "}"
            acc := acc ++ [row]
    return acc

  "{\n  \"schema_version\": \"0.9.5\",\n  \"risk_vectors\": [\n" ++
  String.intercalate ",\n" riskRows ++
  "\n  ],\n  \"external_egress_vectors\": [\n" ++
  String.intercalate ",\n" egressRows ++
  "\n  ]\n}\n"

end LeanRein.Emit

def main (args : List String) : IO UInt32 := do
  match args with
  | ["--emit", outPath] =>
    let expected := LeanRein.Emit.renderCanonicalJson
    IO.FS.writeFile outPath expected
    IO.println s!"[leanrein-gen] emitted {outPath} ({LeanRein.ConfigSchema.canonicalLeaves.length} 4-field leaves)"
    return 0
  | ["--check", targetPath] =>
    let expected := LeanRein.Emit.renderCanonicalJson
    let actual ← IO.FS.readFile targetPath
    if actual == expected then
      IO.println s!"[leanrein-gen] OK: {targetPath} matches LeanRein.ConfigSchema SSOT ({LeanRein.ConfigSchema.canonicalLeaves.length} leaves)"
      return 0
    else
      IO.eprintln s!"[leanrein-gen] DRIFT DETECTED in {targetPath}; re-run `lake exe leanrein-gen --emit {targetPath}`"
      return 1
  | ["--emit-oracle", outPath] =>
    let expected := LeanRein.Emit.renderOracleVectorsJson
    IO.FS.writeFile outPath expected
    IO.println s!"[leanrein-gen] emitted Lean oracle vectors {outPath}"
    return 0
  | ["--check-oracle", targetPath] =>
    let expected := LeanRein.Emit.renderOracleVectorsJson
    let actual ← IO.FS.readFile targetPath
    if actual == expected then
      IO.println s!"[leanrein-gen] OK: {targetPath} matches LeanRein.ApprovalAcl & CapabilityRouter SSOT (480 risk + 36 egress vectors)"
      return 0
    else
      IO.eprintln s!"[leanrein-gen] ORACLE DRIFT DETECTED in {targetPath}; re-run `lake exe leanrein-gen --emit-oracle {targetPath}`"
      return 1
  | ["--stdout"] =>
    IO.print LeanRein.Emit.renderCanonicalJson
    return 0
  | _ =>
    IO.eprintln "Usage: leanrein-gen (--emit <path> | --check <path> | --emit-oracle <path> | --check-oracle <path> | --stdout)"
    return 2
