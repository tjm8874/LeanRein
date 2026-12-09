package policy

// CanDecideApprovalRole enforces human-only approval decisions and role hierarchy
// (`owner` required for protected scopes `scm_merge`, `scm_release`, `trust_core_override`).
//
//lean:ensures (principalKind != "human") ==> !result
//lean:ensures ((actionScope == "scm_merge" || actionScope == "scm_release" || actionScope == "trust_core_override") && memberRole != "owner") ==> !result
func CanDecideApprovalRole(principalKind, memberRole, requiredRole, actionScope string) bool {
	if principalKind != "human" {
		return false
	}
	if requiredRole == "owner" || actionScope == "scm_merge" || actionScope == "scm_release" || actionScope == "trust_core_override" {
		return memberRole == "owner"
	}
	if requiredRole == "admin" {
		return memberRole == "owner" || memberRole == "admin"
	}
	if requiredRole == "member" {
		return memberRole == "owner" || memberRole == "admin" || memberRole == "member"
	}
	return false
}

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
