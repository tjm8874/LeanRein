package policy

// AllowProjectBudget enforces Tier-2 project daily budget including airgapped
// zero-cloud-budget blocking (`dbProjCap == 0 && req > 0`) without int64 overflow.
//
//lean:requires dbProjCap >= 0 && used >= 0 && req >= 0
//lean:ensures (dbProjCap == 0 && req > 0) ==> !result
//lean:ensures (dbProjCap > 0 && req > dbProjCap - used) ==> !result
func AllowProjectBudget(dbProjCap, used, req int) bool {
	if dbProjCap == 0 {
		return req == 0
	}
	if used > dbProjCap {
		return false
	}
	return req <= dbProjCap-used
}

// BoundedSettlement computes the conserved settled micro-USD for a reservation (#73).
// Guarantees `0 <= result <= reserved`, refunds `0` on `refunded`, and never refunds
// `settled_uncancelable_unknown` (returns full `reserved`).
//
//lean:requires reserved >= 0
//lean:ensures 0 <= result && result <= reserved
//lean:ensures (ledgerState == "refunded") ==> result == 0
//lean:ensures (ledgerState == "settled_uncancelable_unknown") ==> result == reserved
func BoundedSettlement(ledgerState string, reserved, reported int) int {
	if ledgerState == "refunded" {
		return 0
	}
	if ledgerState == "settled_uncancelable_unknown" {
		return reserved
	}
	if reported < 0 || reported > reserved {
		return reserved
	}
	return reported
}

// NextChainReserved computes the updated `collab_chains.reserved_micro_usd` after
// releasing `released` micro-USD on cancel/settlement, clamping at 0 (#97).
//
//lean:requires currentReserved >= 0 && released >= 0
//lean:ensures result >= 0 && result <= currentReserved
func NextChainReserved(currentReserved, released int) int {
	if released >= currentReserved {
		return 0
	}
	return currentReserved - released
}

// ShouldEvacuateQuota triggers deterministic checkpoint-and-evacuate once plan
// quota usage reaches the Lean-generated QuotaEvacuatePct (95%) cliff.
//
//lean:requires usedPct >= 0
//lean:ensures result == (usedPct >= QuotaEvacuatePct)
func ShouldEvacuateQuota(usedPct int) bool {
	return usedPct >= QuotaEvacuatePct
}
