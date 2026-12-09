// Package principal implements monotonic TaintClass escalation, zero-approval-fatigue
// deterministic risk_score_bps calculation (LeanRein.ApprovalAcl), and workspace
// secret-path exclusion for PeerDispatchPackets.
package principal

import (
	"path/filepath"
	"strings"
)

type TaintClass string

const (
	TaintNone       TaintClass = "none"
	TaintRepoPinned TaintClass = "repo_pinned"
	TaintExternal   TaintClass = "external"
)

func (t TaintClass) Rank() int {
	switch t {
	case TaintNone:
		return 0
	case TaintRepoPinned:
		return 1
	case TaintExternal:
		return 2
	default:
		return 2
	}
}

// EscalateTaint enforces monotonic taint progression (LeanRein.ApprovalAcl.taint_monotonic).
func EscalateTaint(cur, incoming TaintClass) TaintClass {
	if incoming.Rank() > cur.Rank() {
		return incoming
	}
	return cur
}

type ActionScope string

const (
	ScopeToolCall          ActionScope = "tool_call"
	ScopeChannelForward    ActionScope = "channel_forward"
	ScopePeerEgress        ActionScope = "peer_egress"
	ScopeSCMIssue          ActionScope = "scm_issue"
	ScopeSCMPush           ActionScope = "scm_push"
	ScopeSCMPR             ActionScope = "scm_pr"
	ScopeSCMMerge          ActionScope = "scm_merge"
	ScopeSCMRelease        ActionScope = "scm_release"
	ScopeTrustCoreOverride ActionScope = "trust_core_override"
	ScopeMemoryQuarantine  ActionScope = "memory_quarantine"
)

type SideEffectClass string

const (
	EffectRead          SideEffectClass = "read"
	EffectWriteLocal    SideEffectClass = "write_local"
	EffectWriteExternal SideEffectClass = "write_external"
	EffectDestructive   SideEffectClass = "destructive"
)

func actionFloorBps(scope ActionScope) int {
	switch scope {
	case ScopeSCMMerge, ScopeSCMRelease:
		return 7500
	case ScopeTrustCoreOverride:
		return 9500
	default:
		return 0
	}
}

func baseEffectBps(effect SideEffectClass) int {
	switch effect {
	case EffectRead:
		return 0
	case EffectWriteLocal:
		return 1500
	case EffectWriteExternal:
		return 4500
	case EffectDestructive:
		return 7500
	default:
		return 7500
	}
}

// ComputeRiskBps computes risk_score_bps in [0, 10000].
// Isolated worktree write_local carries boundary_taint_penalty = 0, staying at
// 1500 bps (< 2500 auto-allow threshold) even under external taint
// (LeanRein.ApprovalAcl.write_local_no_approval_fatigue).
func ComputeRiskBps(scope ActionScope, effect SideEffectClass, taint TaintClass, isolatedWorktree bool, sensitiveTarget bool) int {
	base := baseEffectBps(effect)
	penalty := 0
	crossesBoundary := !(effect == EffectRead || (effect == EffectWriteLocal && isolatedWorktree))
	if crossesBoundary {
		switch taint {
		case TaintRepoPinned:
			penalty = 1500
		case TaintExternal:
			penalty = 3000
		}
	}
	bonus := 0
	if sensitiveTarget || scope == ScopeTrustCoreOverride || scope == ScopeSCMRelease || scope == ScopeChannelForward {
		bonus = 2500
	}
	sum := base + penalty + bonus
	if sum > 10000 {
		sum = 10000
	}
	floor := actionFloorBps(scope)
	if floor > sum {
		return floor
	}
	return sum
}

// MaxIdleExpirySec returns the maximum idle expiration window in seconds:
// 15 minutes (900s) for >= 9500 bps critical requests, 2 hours (7200s) otherwise.
func MaxIdleExpirySec(riskBps int) int64 {
	if riskBps >= 9500 {
		return 900
	}
	return 7200
}

// IsForbiddenSecretPath blocks prompt-injected attachment exfiltration via MCP/Peer packets (§12.7).
func IsForbiddenSecretPath(relPath string) bool {
	clean := filepath.ToSlash(filepath.Clean(relPath))
	if clean == "." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return true
	}
	lower := strings.ToLower(clean)
	base := filepath.Base(lower)
	if base == ".env" || strings.HasPrefix(base, ".env.") || base == "credentials.env" {
		return true
	}
	for _, ext := range []string{".pem", ".key", ".p12", ".pfx", ".sqlite", ".sqlite3", ".db", ".db-wal"} {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	parts := strings.Split(lower, "/")
	for _, seg := range parts {
		if seg == "secrets" || seg == ".ssh" || seg == ".aws" || seg == ".gnupg" {
			return true
		}
	}
	if strings.HasPrefix(lower, ".git/") || lower == ".git" {
		return true
	}
	return false
}
