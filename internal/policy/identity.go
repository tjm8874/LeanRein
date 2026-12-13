package policy

// CanShareAcrossProjects enforces strict same-project isolation for topic sharing.
//
//lean:ensures result == (srcProjectID != "" && srcProjectID == dstProjectID)
func CanShareAcrossProjects(srcProjectID, dstProjectID string) bool {
	if srcProjectID == "" {
		return false
	}
	return srcProjectID == dstProjectID
}

// IsEventVisibleInFork enforces point-in-time fork isolation: a forked session
// can only observe parent events with `0 <= eventSeq <= maxVisibleSeq`.
//
//lean:ensures result == (eventSeq >= 0 && maxVisibleSeq >= 0 && eventSeq <= maxVisibleSeq)
func IsEventVisibleInFork(eventSeq, maxVisibleSeq int) bool {
	return eventSeq >= 0 && maxVisibleSeq >= 0 && eventSeq <= maxVisibleSeq
}

// CanRestoreTombstone enforces GDPR tombstone irreversibility (never restorable once scrubbed).
//
//lean:ensures currentlyTombstoned ==> !result
func CanRestoreTombstone(currentlyTombstoned bool) bool {
	return !currentlyTombstoned
}
