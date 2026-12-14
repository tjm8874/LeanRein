// Package policy contains pure, side-effect-free security decision functions
// extracted directly into Lean 4 by `go2lean` (Gate 1G / #91).
//
// Invariants enforced by CI:
//   - Zero trusted-axiom or may-panic directives are permitted in this package.
//   - Every exported policy function has a locked `Refines*` proof in
//     `spec/LeanRein/Bridge/Policy.lean` and is verified by `go2lean run-diff`.
package policy

import "strings"

// VerifyOriginExact enforces strict WebAuthn origin equality (#77, #93).
// Empty expectedOrigin or clientOrigin is always rejected (fail-closed),
// eliminating prefix spoofing (http://localhost.attacker.example) and
// cross-port confusion (http://localhost:31337).
//
//lean:ensures result == (expectedOrigin != "" && clientOrigin != "" && clientOrigin == expectedOrigin)
func VerifyOriginExact(clientOrigin, expectedOrigin string) bool {
	if expectedOrigin == "" || clientOrigin == "" {
		return false
	}
	return clientOrigin == expectedOrigin
}

// VerifyHardwareBiometricAssurance determines whether a WebAuthn assertion
// qualifies for `hardware_biometric_visual_diff` (#93). Both verified hardware
// attestation and the authenticator UV flag are required.
//
//lean:ensures result == (hardwareAttested && uvFlag)
func VerifyHardwareBiometricAssurance(hardwareAttested, uvFlag bool) bool {
	return hardwareAttested && uvFlag
}

// ClampTaintRank maps raw taint ranks to {0 (none), 1 (repo_pinned), 2 (external)}.
// Unknown ranks (< 0 or > 2) fail closed to 2 (external).
//
//lean:ensures 0 <= result && result <= 2
//lean:ensures (rank < 0 || rank > 2) ==> result == 2
//lean:ensures (0 <= rank && rank <= 2) ==> result == rank
func ClampTaintRank(rank int) int {
	if rank < 0 || rank > 2 {
		return 2
	}
	return rank
}

// EscalateTaintRank enforces monotonic taint escalation (none < repo_pinned < external)
// with fail-closed handling for out-of-range inputs (#38, #53, #91).
//
//lean:ensures 0 <= result && result <= 2
//lean:ensures (0 <= currentRank && currentRank <= 2) ==> result >= currentRank
//lean:ensures (0 <= incomingRank && incomingRank <= 2) ==> result >= incomingRank
//lean:ensures (currentRank < 0 || currentRank > 2 || incomingRank < 0 || incomingRank > 2) ==> result == 2
func EscalateTaintRank(currentRank, incomingRank int) int {
	c := ClampTaintRank(currentRank)
	i := ClampTaintRank(incomingRank)
	if i > c {
		return i
	}
	return c
}

// AllowExternalEffect enforces the approval transition guard for external side
// effects (#78, #91, #95). Whenever a run is externally tainted and targets an
// external sink, a valid approved record with matching non-empty canonical hash
// and matching run_id/run_id_audit is mandatory.
//
//lean:ensures result == (!(isExternalTaint && isExternalTarget) || (hasApproval && statusApproved && hashNonEmpty && hashMatches && runIDMatches))
func AllowExternalEffect(isExternalTaint, isExternalTarget, hasApproval, statusApproved, hashNonEmpty, hashMatches, runIDMatches bool) bool {
	if isExternalTaint && isExternalTarget {
		return hasApproval && statusApproved && hashNonEmpty && hashMatches && runIDMatches
	}
	return true
}

// ClampPositiveCap clamps a caller-supplied budget cap strictly downward against
// an authoritative server/DB cap (#14, #89).
//
//lean:requires serverCap >= 0 && callerCap >= 0
//lean:ensures result >= 0
//lean:ensures (serverCap > 0 && callerCap > 0) ==> (result <= serverCap && result <= callerCap)
//lean:ensures (serverCap > 0 && callerCap == 0) ==> result == serverCap
//lean:ensures (serverCap == 0) ==> result == callerCap
func ClampPositiveCap(serverCap, callerCap int) int {
	if serverCap > 0 && callerCap > 0 {
		if callerCap < serverCap {
			return callerCap
		}
		return serverCap
	}
	if serverCap > 0 {
		return serverCap
	}
	return callerCap
}

// CanRefundOnCancel decides whether a run cancellation may immediately refund
// reserved budget (#82, #91, #97). Refund is permitted only when zero external
// effects are in-flight AND zero inference HTTP calls are active.
//
//lean:requires inFlightEffects >= 0 && activeInferenceCalls >= 0
//lean:ensures result == (inFlightEffects == 0 && activeInferenceCalls == 0)
func CanRefundOnCancel(inFlightEffects, activeInferenceCalls int) bool {
	return inFlightEffects == 0 && activeInferenceCalls == 0
}

// IsSafeTargetRef validates a Git branch/ref name before SCM operations (#80, #88, #91).
// Rejects empty refs, leading '-' option injection, whitespace, '..', '@{',
// refspec metacharacters, and trailing '/' or '.' or '.lock'.
//
//lean:ensures result ==> ref != ""
func IsSafeTargetRef(ref string) bool {
	if ref == "" {
		return false
	}
	if strings.HasPrefix(ref, "-") {
		return false
	}
	if strings.HasPrefix(ref, "/") {
		return false
	}
	if strings.HasPrefix(ref, ".") {
		return false
	}
	if strings.HasSuffix(ref, "/") {
		return false
	}
	if strings.HasSuffix(ref, ".") {
		return false
	}
	if strings.HasSuffix(ref, ".lock") {
		return false
	}
	if strings.Contains(ref, "..") {
		return false
	}
	if strings.Contains(ref, "@{") {
		return false
	}
	if strings.Contains(ref, "//") {
		return false
	}
	if strings.Contains(ref, " ") {
		return false
	}
	if strings.Contains(ref, "\t") {
		return false
	}
	if strings.Contains(ref, "\n") {
		return false
	}
	if strings.Contains(ref, "\r") {
		return false
	}
	if strings.Contains(ref, "~") {
		return false
	}
	if strings.Contains(ref, "^") {
		return false
	}
	if strings.Contains(ref, ":") {
		return false
	}
	if strings.Contains(ref, "?") {
		return false
	}
	if strings.Contains(ref, "*") {
		return false
	}
	if strings.Contains(ref, "[") {
		return false
	}
	if strings.Contains(ref, "\\") {
		return false
	}
	return true
}

// CanAutoReconcileChainBalance reports whether a collab_chains balance discrepancy
// is provably a traceable v1.12.1 leak (all settled spend uncredited and excess
// reservation matched 1-to-1 by finalized reservations) and safe to auto-correct (#143, #148).
// Never auto-overwrites unbacked balances (finalizedCnt <= 0), chains with already-credited
// spend (beforeSpent != 0, where manual reservations cannot be separated from settled history),
// or any discrepancy whose excess reservation does not exactly equal finalized reservations.
//
//lean:ensures finalizedCnt <= 0 ==> !result
//lean:ensures beforeRes <= ledgerRes ==> !result
//lean:ensures beforeSpent != 0 ==> !result
//lean:ensures ledgerSettled <= beforeSpent ==> !result
//lean:ensures result ==> beforeRes - ledgerRes == ledgerFinalizedRes
//lean:ensures result ==> ledgerSettled - beforeSpent <= beforeRes - ledgerRes
func CanAutoReconcileChainBalance(finalizedCnt, beforeRes, beforeSpent, ledgerRes, ledgerSettled, ledgerFinalizedRes int) bool {
	if finalizedCnt <= 0 || beforeRes <= ledgerRes || beforeSpent != 0 || ledgerSettled <= beforeSpent {
		return false
	}
	deltaRes := beforeRes - ledgerRes
	deltaSpent := ledgerSettled - beforeSpent
	return deltaRes == ledgerFinalizedRes && deltaSpent <= deltaRes
}

// CanApproveWithSessionToken reports whether an interactive approval may be granted
// using session_token assurance (#151). High-risk (>= HighRiskBiometricBps) and critical
// scopes (scm_merge, scm_release, trust_core_override) always forbid session_token.
//
//lean:ensures riskBps >= 7500 ==> !result
//lean:ensures (scope == "scm_merge" || scope == "scm_release" || scope == "trust_core_override") ==> !result
func CanApproveWithSessionToken(riskBps int, scope string) bool {
	if riskBps >= HighRiskBiometricBps {
		return false
	}
	if scope == "scm_merge" || scope == "scm_release" || scope == "trust_core_override" {
		return false
	}
	return true
}

// CanApproveWithDeviceKey reports whether an interactive approval may be granted
// using a non-biometric device_key signature (#151). High-risk (>= HighRiskBiometricBps)
// and critical scopes (scm_merge, scm_release, trust_core_override) require WebAuthn UV.
//
//lean:ensures riskBps >= 7500 ==> !result
//lean:ensures (scope == "scm_merge" || scope == "scm_release" || scope == "trust_core_override") ==> !result
func CanApproveWithDeviceKey(riskBps int, scope string) bool {
	if riskBps >= HighRiskBiometricBps {
		return false
	}
	if scope == "scm_merge" || scope == "scm_release" || scope == "trust_core_override" {
		return false
	}
	return true
}

// IsHardwareBiometricDeviceKind reports whether an enrolled paired device is a
// hardware biometric kind (biometric_wearable or smartphone_pwa) with both
// biometric_capable and visual_diff_capable flags enabled (#151).
//
//lean:ensures !bioCap ==> !result
//lean:ensures !visCap ==> !result
//lean:ensures (deviceKind != "biometric_wearable" && deviceKind != "smartphone_pwa") ==> !result
func IsHardwareBiometricDeviceKind(deviceKind string, bioCap, visCap bool) bool {
	if !bioCap || !visCap {
		return false
	}
	return deviceKind == "biometric_wearable" || deviceKind == "smartphone_pwa"
}

// CanUseFinalizedTotal requires an exact sum and exhaustion of the same
// transaction's cursor before CanAutoReconcileChainBalance may use it (#189).
//
//lean:ensures result == (!overflowed && !hasMore)
func CanUseFinalizedTotal(overflowed, hasMore bool) bool {
	return !overflowed && !hasMore
}
