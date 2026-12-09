/-
  LeanRein v1.3.0 — OracleKernel (#50)
  Pure Lean 4 kernel reduction (`by decide`, zero `native_decide`, zero compiler trust)
  verifying all 480 risk combinations and all 36 egress combinations directly inside the kernel.
-/
import LeanRein.ApprovalAcl
import LeanRein.CapabilityRouter

namespace LeanRein.OracleKernel

open LeanRein.ConfigSchema
open LeanRein.ApprovalAcl
open LeanRein.CapabilityRouter

def allScopes : List ActionScope :=
  [.toolCall, .channelForward, .peerEgress, .scmIssue, .scmPush,
   .scmPr, .scmMerge, .scmRelease, .trustCoreOverride, .memoryQuarantine]

def allEffects : List SideEffectClass :=
  [.read, .writeLocal, .writeExternal, .destructive]

def allTaints : List TaintClass :=
  [.none, .repoPinned, .external]

def allBools : List Bool := [false, true]

def riskRowValid (s : ActionScope) (e : SideEffectClass) (t : TaintClass) (iso sec : Bool) : Bool :=
  let bps := computeRiskBps s e t iso sec
  decide (bps ≤ 10000) &&
  decide (actionFloorBps s ≤ bps) &&
  (if e == .destructive then decide (7500 ≤ bps) else true) &&
  (if s == .trustCoreOverride then decide (9500 ≤ bps) else true) &&
  (if t == .external then !canAutoApproveViaPlaybook true t s else true)

theorem risk_all_480_kernel_sound :
    allScopes.all (fun s =>
      allEffects.all (fun e =>
        allTaints.all (fun t =>
          allBools.all (fun iso =>
            allBools.all (fun sec => riskRowValid s e t iso sec))))) = true := by
  decide

def allInfModes : List InferenceEgress := [.loopbackOnly, .trustedLanOnly, .cloudAllowed]
def allChanModes : List ChannelEgress := [.none, .allowlisted, .standard]
def allZones : List TrustZone := [.loopback, .trustedLan, .externalCloud]

def egressRowValid (im : InferenceEgress) (cm : ChannelEgress) (tz : TrustZone) (en cons : Bool) : Bool :=
  let ok := canDispatchPeer im cm tz en cons
  (if tz == .externalCloud && im != .cloudAllowed then !ok else true) &&
  (if tz == .externalCloud && cm == .none then !ok else true) &&
  (if !en || !cons then !ok else true)

theorem egress_all_36_kernel_sound :
    allInfModes.all (fun im =>
      allChanModes.all (fun cm =>
        allZones.all (fun tz =>
          allBools.all (fun en =>
            allBools.all (fun cons => egressRowValid im cm tz en cons))))) = true := by
  decide

end LeanRein.OracleKernel
