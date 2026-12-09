package policy

// IsTerminalRunStatus reports whether a run status is absorbing (no further transitions).
//
//lean:ensures result == (status == "completed" || status == "cancelled" || status == "failed")
func IsTerminalRunStatus(status string) bool {
	return status == "completed" || status == "cancelled" || status == "failed"
}

// CanTransitionRunStatus enforces terminal-state absorption on run transitions (#70, v1.6.0).
//
//lean:ensures (from == "completed" || from == "cancelled" || from == "failed") ==> !result
func CanTransitionRunStatus(from, to string) bool {
	if IsTerminalRunStatus(from) {
		return false
	}
	if from == "" || to == "" {
		return false
	}
	return to == "queued" || to == "running" || to == "waiting_approval" ||
		to == "waiting_human_browser" || to == "reconcile_required" ||
		to == "completed" || to == "cancelled" || to == "failed"
}

// CanTransitionApprovalStatus enforces that only `pending` approvals may transition
// to a terminal decision (`approved`, `rejected`, `expired`).
//
//lean:ensures result == (from == "pending" && (to == "approved" || to == "rejected" || to == "expired"))
func CanTransitionApprovalStatus(from, to string) bool {
	if from != "pending" {
		return false
	}
	return to == "approved" || to == "rejected" || to == "expired"
}

// CanFinalizeEffect prevents a `canceled_before_dispatch` external effect from
// ever being finalized, while permitting valid terminal transitions (`confirmed`,
// `dispatched_unknown`, `canceled_before_dispatch`, `failed`) (#36, #100).
//
//lean:ensures (currentStatus == "canceled_before_dispatch") ==> !result
func CanFinalizeEffect(currentStatus, targetStatus string) bool {
	if currentStatus == "canceled_before_dispatch" {
		return false
	}
	return targetStatus == "confirmed" || targetStatus == "dispatched_unknown" ||
		targetStatus == "canceled_before_dispatch" || targetStatus == "failed"
}

// StallAction returns 0 (continue), 1 (inject warning), or 2 (halt loop_detected)
// using the Lean-generated StallWarnSteps (8) and StallHaltSteps (10) cliffs.
//
//lean:requires stallCount >= 0
//lean:ensures 0 <= result && result <= 2
//lean:ensures (stallCount >= StallHaltSteps) ==> result == 2
//lean:ensures (stallCount >= StallWarnSteps && stallCount < StallHaltSteps) ==> result == 1
//lean:ensures (stallCount < StallWarnSteps) ==> result == 0
func StallAction(stallCount int) int {
	if stallCount >= StallHaltSteps {
		return 2
	}
	if stallCount >= StallWarnSteps {
		return 1
	}
	return 0
}
