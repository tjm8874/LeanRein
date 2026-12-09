/-
Proofs of the contracts in Policy.

go2lean made this file. `go2lean gen` adds a proof for each new
function; it does not change the proofs that are here.
-/
import LeanRein.Gen.Policy

open Go2Lean Std.WP

namespace LeanRein.Policy

theorem VerifyOriginExact.correct : VerifyOriginExact.spec := by
  intro clientOrigin expectedOrigin
  go_verify [VerifyOriginExact]
go_spec VerifyOriginExact.correct

theorem VerifyHardwareBiometricAssurance.correct : VerifyHardwareBiometricAssurance.spec := by
  intro hardwareAttested uvFlag
  go_verify [VerifyHardwareBiometricAssurance]
go_spec VerifyHardwareBiometricAssurance.correct

theorem ClampTaintRank.correct : ClampTaintRank.spec := by
  intro rank
  go_verify [ClampTaintRank]
go_spec ClampTaintRank.correct

theorem EscalateTaintRank.correct : EscalateTaintRank.spec := by
  intro currentRank incomingRank
  go_verify [EscalateTaintRank]
go_spec EscalateTaintRank.correct

theorem AllowExternalEffect.correct : AllowExternalEffect.spec := by
  intro isExternalTaint isExternalTarget hasApproval statusApproved hashNonEmpty hashMatches runIDMatches
  go_verify [AllowExternalEffect]
go_spec AllowExternalEffect.correct

theorem ClampPositiveCap.correct : ClampPositiveCap.spec := by
  intro serverCap callerCap
  go_verify [ClampPositiveCap]
go_spec ClampPositiveCap.correct

theorem CanRefundOnCancel.correct : CanRefundOnCancel.spec := by
  intro inFlightEffects activeInferenceCalls
  go_verify [CanRefundOnCancel]
go_spec CanRefundOnCancel.correct

theorem IsSafeTargetRef.correct : IsSafeTargetRef.spec := by
  intro ref
  go_verify [IsSafeTargetRef]
go_spec IsSafeTargetRef.correct

end LeanRein.Policy
