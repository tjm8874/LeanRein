/-
  LeanRein v0.9.5 — Emit
  Deterministic Self-Documented JSON emitter & drift checker for:
  1. `config/default.leanrein.json` from `LeanRein.ConfigSchema`, and
  2. `config/oracle_vectors.leanrein.json` exhaustive Lean-to-Go oracle table
     (480 risk vectors + ceiling lattice + 2-axis egress dispatch table, #23).
-/
import LeanRein.ConfigSchema
import LeanRein.ApprovalAcl
import LeanRein.ClientSurface
import LeanRein.CapabilityRouter
import LeanRein.Constants
import LeanRein.SQLSchemaSSOT
import LeanRein.SSOTIr
import LeanRein.StatementAbort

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

/-- Session membership and optional connector facts in the SQLite parity fixture.
    The expected decision is evaluated here by the same IR that emits the guards. -/
private def editorRows : List String := Id.run do
  let mut rows := []
  let targets : List (Option String × String × Option String × String) :=
    [(none, "", none, "qwen"),
     (some "agent:qwen", "lead_editor", some "qwen", "qwen"),
     (some "agent:qwen", "lead_editor", some "qwen", "other"),
     (some "agent:grok", "reviewer", some "grok", "grok"),
     (some "agent:claude", "", some "claude", "claude"),
     (some "human:owner", "lead_editor", none, "local")]
  for update in allBools do
    for old in (if update then [none, some "agent:qwen", some "human:owner"] else [none]) do
      for (lead, role, model, family) in targets do
        for next in (if update then [1, 2, 3, 4] else [1] : List Nat) do
          let prev := if update then 2 else 0
          let ok := LeanRein.SSOTIr.canSetChainEditorSpec id update old.isSome lead.isSome model.isSome
            (old.getD "") (lead.getD "") role (model.getD "") family prev next
          let str := fun s => "\"" ++ escapeJsonString s ++ "\""
          rows := rows ++ ["    {\"update\":" ++ renderBool update ++
            ",\"had\":" ++ renderBool old.isSome ++ ",\"assigned\":" ++ renderBool lead.isSome ++
            ",\"bound\":" ++ renderBool model.isSome ++ ",\"oldID\":" ++ str (old.getD "") ++
            ",\"newID\":" ++ str (lead.getD "") ++ ",\"role\":" ++ str role ++
            ",\"model\":" ++ str (model.getD "") ++ ",\"family\":" ++ str family ++
            ",\"prev\":" ++ toString prev ++ ",\"next\":" ++ toString next ++
            ",\"allow\":" ++ renderBool ok ++ "}"]
  return rows

private def roundRow (update : Bool) (chainLead : Option String) (lead family chainFamily : String)
    (model prior : Option String) : String :=
  let ok := LeanRein.SSOTIr.canWriteRoundSpec update chainLead.isSome model.isSome prior.isSome
    lead (chainLead.getD "") family chainFamily (model.getD "") (prior.getD "")
  let str := fun s => "\"" ++ escapeJsonString s ++ "\""
  let opt := fun (s : Option String) => (s.map str).getD "null"
  "    {\"update\":" ++ renderBool update ++ ",\"chainLead\":" ++ opt chainLead ++
    ",\"lead\":" ++ str lead ++ ",\"family\":" ++ str family ++
    ",\"chainFamily\":" ++ str chainFamily ++ ",\"model\":" ++ opt model ++
    ",\"prior\":" ++ opt prior ++ ",\"allow\":" ++ renderBool ok ++ "}"

/-- A connector can change after the chain was opened. A recorded empty string
    still binds the family. Updates start from a valid, already stored round. -/
private def roundRows : List String := Id.run do
  let mut rows := []
  let agent := some "agent:qwen"
  let owner := some "human:owner"
  let targets : List (Option String × String × Option String) :=
    [(agent, "agent:qwen", some "qwen"), (agent, "agent:qwen", some "other"),
     (owner, "human:owner", none), (owner, "human:alice", none),
     (none, "human:owner", none), (none, "", none)]
  for (chainLead, lead, model) in targets do
    for family in ["qwen", "other"] do
      for prior in [none, some "qwen", some "other", some ""] do
        rows := rows ++ [roundRow false chainLead lead family "qwen" model prior]
  return rows ++ [
    roundRow false owner "human:owner" "" "" none (some ""),
    roundRow false owner "human:owner" "" "" none (some "qwen"),
    roundRow true owner "human:owner" "qwen" "qwen" none (some "qwen"),
    roundRow true agent "agent:qwen" "qwen" "qwen" (some "qwen") (some "other")]

private def recheckRows : List String :=
  LeanRein.SSOTIr.releaseStagesFSM.states.flatMap fun stage =>
    LeanRein.SSOTIr.releaseRechecks.map fun r =>
      let next := LeanRein.SSOTIr.recheckNextStage stage r.wire
      let yank := LeanRein.SSOTIr.shouldYankReleaseSpec (LeanRein.SSOTIr.peerBool id) stage r.wire
      "    {\"stage\":\"" ++ escapeJsonString stage ++ "\",\"status\":\"" ++ escapeJsonString r.wire ++
        "\",\"next\":\"" ++ escapeJsonString next ++ "\",\"yank\":" ++ renderBool yank ++ "}"

open LeanRein.StatementAbort in
private def cascadeRow (mode : String) (action : Conflict) (inner : String) : String :=
  let initial : State := { outerStage := "scouting", innerStage := inner }
  let result := cascade action { initial with earlier := true } "drafting"
  let seen := result.pending.getD initial
  let (final, committed) := finish initial result
  "    {\"mode\":\"" ++ mode ++ "\",\"start\":\"" ++ escapeJsonString inner ++
    "\",\"rejected\":" ++ renderBool result.rejected ++
    ",\"outer\":\"" ++ escapeJsonString seen.outerStage ++
    "\",\"inner\":\"" ++ escapeJsonString seen.innerStage ++
    "\",\"earlier\":" ++ renderBool seen.earlier ++ ",\"active\":" ++ renderBool result.pending.isSome ++
    ",\"later\":" ++ renderBool final.later ++ ",\"committed\":" ++ renderBool committed ++ "}"

private def publicationRows : List String :=
  LeanRein.SSOTIr.releaseStagesFSM.states.flatMap fun stage =>
    [false, true].map fun stamped =>
      let frozen := LeanRein.SSOTIr.receiptFrozenSpec (LeanRein.SSOTIr.peerBool id) stage stamped
      "    {\"stage\":\"" ++ escapeJsonString stage ++ "\",\"stamped\":" ++ renderBool stamped ++
        ",\"frozen\":" ++ renderBool frozen ++ "}"

private def cascadeRows : List String :=
  (LeanRein.SSOTIr.collabChainsFSM.states.map (cascadeRow "ABORT" .abortStatement)) ++
    [cascadeRow "FAIL" .keepChanges "completed", cascadeRow "ROLLBACK" .rollbackTransaction "completed"]

private def oracleGroups : List (String × List String) :=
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

  [("risk", riskRows), ("external_egress", egressRows), ("editor", editorRows),
   ("round", roundRows), ("recheck", recheckRows), ("statement_abort", cascadeRows),
   ("publication", publicationRows)]

def renderOracleVectorsJson : String :=
  let groups := oracleGroups.map fun (name, rows) =>
    "  \"" ++ name ++ "_vectors\": [\n" ++ String.intercalate ",\n" rows ++ "\n  ]"
  "{\n  \"schema_version\": \"0.9.5\",\n" ++ String.intercalate ",\n" groups ++ "\n}\n"

def oracleSummary : String :=
  String.intercalate ", " (oracleGroups.map fun (name, rows) => s!"{name}={rows.length}")

def renderGoConstants : String :=
  "// Code generated by `lake exe leanrein-gen --emit-go-constants` from spec/LeanRein/Constants.lean. DO NOT EDIT.\n" ++
  "package policy\n\n" ++
  "const (\n" ++
  "\tWriteLocalWorktreeBps  = " ++ toString LeanRein.Constants.writeLocalWorktreeBps ++ "\n" ++
  "\tAutoAllowMaxBps        = " ++ toString LeanRein.Constants.autoAllowMaxBps ++ "\n" ++
  "\tPlaybookDefaultRiskBps = " ++ toString LeanRein.Constants.playbookDefaultRiskBps ++ "\n" ++
  "\tHighRiskBiometricBps   = " ++ toString LeanRein.Constants.highRiskBiometricBps ++ "\n" ++
  "\tPlaybookMaxRiskBps     = " ++ toString LeanRein.Constants.playbookMaxRiskBps ++ "\n" ++
  "\tMinAssuranceProofLen   = " ++ toString LeanRein.Constants.minAssuranceProofLen ++ "\n" ++
  "\tTrustCoreOverrideBps   = " ++ toString LeanRein.Constants.trustCoreOverrideBps ++ "\n" ++
  "\tMaxRiskBps             = " ++ toString LeanRein.Constants.maxRiskBps ++ "\n" ++
  "\tMergePolicyDefaultMaxDiffLines = " ++ toString LeanRein.Constants.mergePolicyDefaultMaxDiffLines ++ "\n" ++
  "\tMergePolicyMaxTTLSec   = " ++ toString LeanRein.Constants.mergePolicyMaxTTLSec ++ "\n" ++
  "\tStallWarnSteps         = " ++ toString LeanRein.Constants.stallWarnSteps ++ "\n" ++
  "\tStallHaltSteps         = " ++ toString LeanRein.Constants.stallHaltSteps ++ "\n" ++
  "\tMaxScanRows            = " ++ toString LeanRein.Constants.maxScanRows ++ "\n" ++
  "\tMaxRetryAttempts       = " ++ toString LeanRein.Constants.maxRetryAttempts ++ "\n" ++
  "\tQuotaEvacuatePct       = " ++ toString LeanRein.Constants.quotaEvacuatePct ++ "\n" ++
  "\tMaxCompactionPending   = " ++ toString LeanRein.Constants.maxCompactionPending ++ "\n" ++
  "\tMaxInlineOverflowBytes = " ++ toString LeanRein.Constants.maxInlineOverflowBytes ++ "\n" ++
  "\tDefaultChallengeTTLSec  = " ++ toString LeanRein.Constants.defaultChallengeTTLSec ++ "\n" ++
  "\tMaxChallengeTTLSec      = " ++ toString LeanRein.Constants.maxChallengeTTLSec ++ "\n" ++
  "\tDefaultIdleTTLSec       = " ++ toString LeanRein.Constants.defaultIdleTTLSec ++ "\n" ++
  "\tDefaultHardTTLSec       = " ++ toString LeanRein.Constants.defaultHardTTLSec ++ "\n" ++
  "\tApprovalHardTTLMaxSec   = " ++ toString LeanRein.Constants.approvalHardTTLMaxSec ++ "\n" ++
  "\tCanonicalRegularTables  = " ++ toString LeanRein.Constants.canonicalRegularTables ++ "\n" ++
  "\tCanonicalTotalTables    = " ++ toString LeanRein.Constants.canonicalTotalTables ++ "\n" ++
  "\tCanonicalTriggers       = " ++ toString LeanRein.Constants.canonicalTriggers ++ "\n" ++
  "\tLegacyV110RegularTables = " ++ toString LeanRein.Constants.legacyV110RegularTables ++ "\n" ++
  "\tLegacyV110Triggers      = " ++ toString LeanRein.Constants.legacyV110Triggers ++ "\n" ++
  "\tLegacyV120RegularTables = " ++ toString LeanRein.Constants.legacyV120RegularTables ++ "\n" ++
  "\tLegacyV120Triggers      = " ++ toString LeanRein.Constants.legacyV120Triggers ++ "\n" ++
  "\tLegacyV180Triggers      = " ++ toString LeanRein.Constants.legacyV180Triggers ++ "\n" ++
  "\tLegacyV1120Triggers     = " ++ toString LeanRein.Constants.legacyV1120Triggers ++ "\n" ++
  "\tLegacyV1140Triggers     = " ++ toString LeanRein.Constants.legacyV1140Triggers ++ "\n" ++
  "\tLegacyV202Triggers      = " ++ toString LeanRein.Constants.legacyV202Triggers ++ "\n" ++
  "\tLegacyV1190Triggers     = " ++ toString LeanRein.Constants.legacyV1190Triggers ++ "\n" ++
  ")\n"

private def renderStrArray (xs : List String) : String :=
  "[" ++ String.intercalate ", " (xs.map (fun s => "\"" ++ escapeJsonString s ++ "\"")) ++ "]"

def renderSqlSchemaContractJson : String :=
  let tablesJson := LeanRein.SQLSchemaSSOT.criticalTableContracts.map (fun t =>
    "    {\"table\": \"" ++ escapeJsonString t.tableName ++
    "\", \"required_columns\": " ++ renderStrArray t.requiredColumns ++ "}")
  let enumsJson := LeanRein.SQLSchemaSSOT.closedEnumContracts.map (fun e =>
    "    {\"table\": \"" ++ escapeJsonString e.tableName ++
    "\", \"column\": \"" ++ escapeJsonString e.columnName ++
    "\", \"allowed_values\": " ++ renderStrArray e.allowedValues ++ "}")
  let triggersJson := LeanRein.SQLSchemaSSOT.criticalTriggerContracts.map (fun tr =>
    "    {\"trigger\": \"" ++ escapeJsonString tr.triggerName ++
    "\", \"table\": \"" ++ escapeJsonString tr.tableName ++
    "\", \"timing\": \"" ++ escapeJsonString tr.timing ++
    "\", \"must_contain_sql\": " ++ renderStrArray tr.mustContainSQL ++ "}")
  "{\n" ++
  "  \"schema_version\": \"1.19.0\",\n" ++
  "  \"canonical_counts\": {\n" ++
  "    \"regular_tables\": " ++ toString LeanRein.Constants.canonicalRegularTables ++ ",\n" ++
  "    \"total_tables\": " ++ toString LeanRein.Constants.canonicalTotalTables ++ ",\n" ++
  "    \"triggers\": " ++ toString LeanRein.Constants.canonicalTriggers ++ "\n" ++
  "  },\n" ++
  "  \"external_approval_target_kinds\": " ++ renderStrArray LeanRein.SQLSchemaSSOT.externalApprovalTargetKinds ++ ",\n" ++
  "  \"joint_vectors\": [" ++ String.intercalate "," (LeanRein.SSOTIr.jointVectors.map fun (pre, st, ok) =>
    "[\"" ++ pre ++ "\",\"" ++ st ++ "\"," ++ toString ok ++ "]") ++ "],\n" ++
  "  \"critical_tables\": [\n" ++ String.intercalate ",\n" tablesJson ++ "\n  ],\n" ++
  "  \"closed_enums\": [\n" ++ String.intercalate ",\n" enumsJson ++ "\n  ],\n" ++
  "  \"critical_triggers\": [\n" ++ String.intercalate ",\n" triggersJson ++ "\n  ]\n" ++
  "}\n"

/-- One-way emitter for Gate 2F forbidden cliff patterns + Go AST method wiring manifest (#135).
    Derives every cliff numeric literal directly from `LeanRein.Constants` and every AST rule
    from `LeanRein.SSOTIr.astMethodWiringRules`. -/
def renderPolicyWiringRulesJson : String :=
  let riskVals := String.intercalate "|"
    [ toString LeanRein.Constants.writeLocalWorktreeBps
    , toString LeanRein.Constants.autoAllowMaxBps
    , toString LeanRein.Constants.highRiskBiometricBps
    , toString LeanRein.Constants.trustCoreOverrideBps
    ]
  let ttlVals := String.intercalate "|"
    [ toString LeanRein.Constants.maxChallengeTTLSec
    , toString LeanRein.Constants.defaultIdleTTLSec
    , toString LeanRein.Constants.defaultHardTTLSec
    ]
  let schemaVals := String.intercalate "|"
    [ toString LeanRein.Constants.legacyV110Triggers
    , toString LeanRein.Constants.legacyV120Triggers
    , toString LeanRein.Constants.legacyV110RegularTables
    , toString LeanRein.Constants.canonicalRegularTables
    , toString LeanRein.Constants.legacyV180Triggers
    , toString LeanRein.Constants.legacyV1120Triggers
    , toString LeanRein.Constants.canonicalTriggers
    ]
  let stallVals := String.intercalate "|"
    [ toString LeanRein.Constants.stallWarnSteps
    , toString LeanRein.Constants.stallHaltSteps
    ]
  let cliffSpecs : List (String × String) :=
    [ ("\\b(?:bps|riskBps|usedBps|minConf)\\s*(?:<=|>=|<|>|==|=)\\s*(?:" ++ riskVals ++ ")\\b",
       "risk/quota cliff bps literal (use policy.* constant)")
    , ("\\bttlSec\\s*(?:<=|>=|<|>|==|=)\\s*(?:" ++ ttlVals ++ ")\\b",
       "TTL cliff literal (use policy.MaxChallengeTTLSec/DefaultIdleTTLSec/DefaultHardTTLSec)")
    , ("\\b(?:reg|trg)\\s*==\\s*(?:" ++ schemaVals ++ ")\\b",
       "schema table/trigger count literal (use policy.Canonical*/Legacy* constant)")
    , ("\\b(?:stallCount|nextStall|StepsWithoutProgress)\\s*(?:<=|>=|<|>|==)\\s*(?:" ++ stallVals ++ ")\\b",
       "stall cliff literal (use policy.StallWarnSteps/StallHaltSteps)")
    , ("\\b(?:usedPct|quotaPct)\\s*(?:<=|>=|<|>|==)\\s*" ++ toString LeanRein.Constants.quotaEvacuatePct ++ "\\b",
       "quota evacuate cliff literal (use policy.QuotaEvacuatePct)")
    , ("\\bpendingCount\\s*(?:<=|>=|<|>|==)\\s*" ++ toString LeanRein.Constants.maxCompactionPending ++ "\\b",
       "compaction pending cliff literal (use policy.MaxCompactionPending)")
    ]
  let cliffJson := cliffSpecs.map (fun (pat, desc) =>
    "    {\"regex\": \"" ++ escapeJsonString pat ++ "\", \"description\": \"" ++ escapeJsonString desc ++ "\"}")
  let astJson := LeanRein.SSOTIr.astMethodWiringRules.map (fun r =>
    let optReq := if r.requiredCall.isEmpty then "" else ", \"required_call\": \"" ++ escapeJsonString r.requiredCall ++ "\""
    let optForbid := if r.forbiddenCall.isEmpty then "" else ", \"forbidden_call\": \"" ++ escapeJsonString r.forbiddenCall ++ "\""
    "    {\"file\": \"" ++ escapeJsonString r.file ++
    "\", \"method\": \"" ++ escapeJsonString r.method ++ "\"" ++
    optReq ++ optForbid ++
    ", \"reason\": \"" ++ escapeJsonString r.reason ++ "\"}")
  "{\n" ++
  "  \"schema_version\": \"1.19.0\",\n" ++
  "  \"generated_by\": \"lake exe leanrein-gen --emit-policy-wiring\",\n" ++
  "  \"forbidden_cliff_patterns\": [\n" ++ String.intercalate ",\n" cliffJson ++ "\n  ],\n" ++
  "  \"ast_method_wiring_rules\": [\n" ++ String.intercalate ",\n" astJson ++ "\n  ]\n" ++
  "}\n"

end LeanRein.Emit

def main (args : List String) : IO UInt32 := do
  match args with
  | ["--client-entries"] =>
    IO.println LeanRein.ClientSurface.entryRows
    return 0
  | ["--client-states"] =>
    IO.println LeanRein.ClientSurface.stateRows
    return 0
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
      IO.println s!"[leanrein-gen] OK: {targetPath} matches Lean oracle vectors ({LeanRein.Emit.oracleSummary})"
      return 0
    else
      IO.eprintln s!"[leanrein-gen] ORACLE DRIFT DETECTED in {targetPath}; re-run `lake exe leanrein-gen --emit-oracle {targetPath}`"
      return 1
  | ["--emit-go-constants", outPath] =>
    let expected := LeanRein.Emit.renderGoConstants
    IO.FS.writeFile outPath expected
    IO.println s!"[leanrein-gen] emitted Lean Cliff constants {outPath}"
    return 0
  | ["--check-go-constants", targetPath] =>
    let expected := LeanRein.Emit.renderGoConstants
    let actual ← IO.FS.readFile targetPath
    if actual == expected then
      IO.println s!"[leanrein-gen] OK: {targetPath} matches LeanRein.Constants SSOT ({LeanRein.Constants.canonicalTriggers} triggers)"
      return 0
    else
      IO.eprintln s!"[leanrein-gen] GO CONSTANTS DRIFT DETECTED in {targetPath}; re-run `lake exe leanrein-gen --emit-go-constants {targetPath}`"
      return 1
  | ["--emit-store", file] =>
    IO.FS.writeFile file LeanRein.SSOTIr.storeBindings
    return 0
  | ["--check-store", file] =>
    if (← IO.FS.readFile file) != LeanRein.SSOTIr.storeBindings then
      IO.eprintln "Store bindings drift"
      return 1
    return 0
  | ["--emit-go-machines", outPath] =>
    let expected := LeanRein.SSOTIr.renderGoMachines
    IO.FS.writeFile outPath expected
    IO.println s!"[leanrein-gen] emitted Lean SSOT FSM Go policy {outPath}"
    return 0
  | ["--check-go-machines", targetPath] =>
    let expected := LeanRein.SSOTIr.renderGoMachines
    let actual ← IO.FS.readFile targetPath
    if actual == expected then
      IO.println s!"[leanrein-gen] OK: {targetPath} matches LeanRein.SSOTIr FSMs ({LeanRein.SSOTIr.allStateMachines.length} state machines)"
      return 0
    else
      IO.eprintln s!"[leanrein-gen] GO MACHINES DRIFT DETECTED in {targetPath}; re-run `lake exe leanrein-gen --emit-go-machines {targetPath}`"
      return 1
  | ["--emit-sql-triggers", outPath] =>
    let expected := LeanRein.SSOTIr.renderAllSQLTriggersBlock
    IO.FS.writeFile outPath expected
    IO.println s!"[leanrein-gen] emitted Lean SSOT SQL triggers {outPath}"
    return 0
  | ["--check-sql-triggers", schemaPath] =>
    let expected := LeanRein.SSOTIr.renderAllSQLTriggersBlock
    let actual ← IO.FS.readFile schemaPath
    let marker := "-- BEGIN LEAN-GENERATED SSOT TRIGGERS"
    match actual.splitOn marker with
    | [_, rest] =>
      let found := marker ++ rest
      if found == expected then
        IO.println s!"[leanrein-gen] OK: {schemaPath} Lean-generated FSM trigger block matches LeanRein.SSOTIr byte-for-byte"
        return 0
      else
        IO.eprintln s!"[leanrein-gen] SQL TRIGGERS DRIFT DETECTED in {schemaPath}; re-sync from `lake exe leanrein-gen --emit-sql-triggers`"
        return 1
    | _ =>
      IO.eprintln s!"[leanrein-gen] MISSING Lean-generated trigger block marker in {schemaPath}"
      return 1
  | ["--emit-sql-contract", outPath] =>
    let expected := LeanRein.Emit.renderSqlSchemaContractJson
    IO.FS.writeFile outPath expected
    IO.println s!"[leanrein-gen] emitted Lean SQL schema contract {outPath}"
    return 0
  | ["--check-sql-contract", targetPath] =>
    let expected := LeanRein.Emit.renderSqlSchemaContractJson
    let actual ← IO.FS.readFile targetPath
    if actual == expected then
      IO.println s!"[leanrein-gen] OK: {targetPath} matches LeanRein.SQLSchemaSSOT (12 tables, 59 closed enums, {LeanRein.SQLSchemaSSOT.criticalTriggerContracts.length} critical triggers)"
      return 0
    else
      IO.eprintln s!"[leanrein-gen] SQL CONTRACT DRIFT DETECTED in {targetPath}; re-run `lake exe leanrein-gen --emit-sql-contract {targetPath}`"
      return 1
  | ["--emit-policy-wiring", outPath] =>
    let expected := LeanRein.Emit.renderPolicyWiringRulesJson
    IO.FS.writeFile outPath expected
    IO.println s!"[leanrein-gen] emitted Lean SSOT Gate 2F policy wiring manifest {outPath}"
    return 0
  | ["--check-policy-wiring", targetPath] =>
    let expected := LeanRein.Emit.renderPolicyWiringRulesJson
    let actual ← IO.FS.readFile targetPath
    if actual == expected then
      IO.println s!"[leanrein-gen] OK: {targetPath} matches LeanRein.SSOTIr + Constants Gate 2F wiring manifest ({LeanRein.SSOTIr.astMethodWiringRules.length} AST rules)"
      return 0
    else
      IO.eprintln s!"[leanrein-gen] POLICY WIRING DRIFT DETECTED in {targetPath}; re-run `lake exe leanrein-gen --emit-policy-wiring {targetPath}`"
      return 1
  | ["--check"] =>
    let checks : List (String × String × String) :=
      [ ("../config/default.leanrein.json", LeanRein.Emit.renderCanonicalJson, "--emit")
      , ("../config/oracle_vectors.leanrein.json", LeanRein.Emit.renderOracleVectorsJson, "--emit-oracle")
      , ("../internal/policy/constants_gen.go", LeanRein.Emit.renderGoConstants, "--emit-go-constants")
      , ("../internal/policy/machines_gen.go", LeanRein.SSOTIr.renderGoMachines, "--emit-go-machines")
      , ("../config/sql_schema_contract.leanrein.json", LeanRein.Emit.renderSqlSchemaContractJson, "--emit-sql-contract")
      , ("../ci/policy_wiring_rules.gen.json", LeanRein.Emit.renderPolicyWiringRulesJson, "--emit-policy-wiring")
      ]
    for (p, exp, flag) in checks do
      let act ← IO.FS.readFile p
      if act != exp then
        IO.eprintln s!"[leanrein-gen] DRIFT DETECTED in {p}; re-run `lake exe leanrein-gen {flag} {p}`"
        return 1
    let schemaAct ← IO.FS.readFile "../db/schema.sql"
    let marker := "-- BEGIN LEAN-GENERATED SSOT TRIGGERS"
    match schemaAct.splitOn marker with
    | [_, rest] =>
      if marker ++ rest != LeanRein.SSOTIr.renderAllSQLTriggersBlock then
        IO.eprintln "[leanrein-gen] SQL TRIGGERS DRIFT DETECTED in ../db/schema.sql"
        return 1
    | _ =>
      IO.eprintln "[leanrein-gen] MISSING Lean-generated trigger block marker in ../db/schema.sql"
      return 1
    IO.println "[leanrein-gen] OK: all 7 Lean SSOT generated artifacts match zero-drift."
    return 0
  | ["--stdout"] =>
    IO.print LeanRein.Emit.renderCanonicalJson
    return 0
  | _ =>
    IO.eprintln "Usage: leanrein-gen (--emit <path> | --check <path> | --emit-oracle <path> | --check-oracle <path> | --stdout)"
    return 2
