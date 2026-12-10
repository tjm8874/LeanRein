package policy

// StallAction returns 0 (continue), 1 (inject warning), or 2 (halt loop_detected)
// using the Lean-generated StallWarnSteps (8) and StallHaltSteps (9) cliffs.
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
