/-
  LeanRein v1.6.0 — Constants (Cliff SSOT)
  Single Source of Truth for all security, FSM, TTL, and budget cliff constants.
  Emitted directly to `internal/policy/constants_gen.go` by `lake exe leanrein-gen`
  and verified 0-byte zero-drift in Gate 1.
-/

import LeanRein.SSOTIr

namespace LeanRein.Constants

/-! ## Risk Score Cliffs (basis points, 0..10000) -/
def writeLocalWorktreeBps : Nat := 1500
def autoAllowMaxBps       : Nat := 2500
def highRiskBiometricBps  : Nat := LeanRein.SSOTIr.approvalHighRiskBiometricBps
def minAssuranceProofLen  : Nat := LeanRein.SSOTIr.approvalMinProofLen
def trustCoreOverrideBps  : Nat := 9500
def maxRiskBps            : Nat := 10000

/-! ## Agent Loop, Quota & Compaction Cliffs -/
def stallWarnSteps         : Nat := 8
def stallHaltSteps         : Nat := 9
def maxScanRows            : Nat := LeanRein.LoopGuards.maxScanRows
def maxRetryAttempts       : Nat := LeanRein.LoopGuards.maxRetryAttempts
def quotaEvacuatePct       : Nat := 95
def maxCompactionPending   : Nat := 20
def maxInlineOverflowBytes : Nat := 4096

/-! ## Approval & Challenge TTL Cliffs (seconds) -/
def defaultChallengeTTLSec : Nat := 180
def maxChallengeTTLSec     : Nat := 300
def defaultIdleTTLSec      : Nat := 900
def defaultHardTTLSec      : Nat := 3600
def approvalHardTTLMaxSec  : Nat := 86400

/-! ## SQLite Kernel Canonical & Legacy Schema Counts -/
def baseCanonicalTriggers   : Nat := 50
def extraGeneratedTriggers  : Nat := 1
def canonicalRegularTables  : Nat := 52
def canonicalTotalTables    : Nat := 62
def canonicalTriggers       : Nat := baseCanonicalTriggers + LeanRein.SSOTIr.allStateMachines.length + extraGeneratedTriggers
def legacyV110RegularTables : Nat := 51
def legacyV110Triggers      : Nat := 48
def legacyV120RegularTables : Nat := 52
def legacyV120Triggers      : Nat := 50
def legacyV180Triggers      : Nat := 53
def legacyV1120Triggers     : Nat := 55
def legacyV1140Triggers     : Nat := 58

/-! ## Formal Cliff Ordering & Positivity Theorems -/

theorem risk_cliffs_strictly_ordered :
    writeLocalWorktreeBps < autoAllowMaxBps ∧
    autoAllowMaxBps < highRiskBiometricBps ∧
    highRiskBiometricBps < trustCoreOverrideBps ∧
    trustCoreOverrideBps ≤ maxRiskBps := by
  decide

theorem loop_and_ttl_cliffs_sound :
    0 < stallWarnSteps ∧
    stallWarnSteps < stallHaltSteps ∧
    0 < quotaEvacuatePct ∧
    quotaEvacuatePct < 100 ∧
    0 < defaultChallengeTTLSec ∧
    defaultChallengeTTLSec ≤ maxChallengeTTLSec ∧
    maxChallengeTTLSec ≤ defaultIdleTTLSec ∧
    defaultIdleTTLSec ≤ defaultHardTTLSec ∧
    defaultHardTTLSec ≤ approvalHardTTLMaxSec ∧
    0 < minAssuranceProofLen ∧
    0 < maxScanRows ∧
    0 < maxRetryAttempts ∧
    0 < maxCompactionPending := by
  decide

end LeanRein.Constants
