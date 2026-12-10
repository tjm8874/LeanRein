// Package principal implements closed enum parsers, monotonic TaintClass escalation,
// zero-approval-fatigue deterministic risk_score_bps calculation unified 1-to-1 with
// `spec/LeanRein/ApprovalAcl.lean` (#23), and workspace secret-path exclusion.
package principal

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/tjm8874/LeanRein/internal/policy"
)

var (
	ErrInvalidTaintClass  = errors.New("invalid taint_class (expected none|repo_pinned|external)")
	ErrInvalidActionScope = errors.New("invalid action_scope")
	ErrInvalidSideEffect  = errors.New("invalid side_effect_class (expected read|write_local|write_external|destructive)")
)

type TaintClass string

const (
	TaintNone       TaintClass = "none"
	TaintRepoPinned TaintClass = "repo_pinned"
	TaintExternal   TaintClass = "external"
)

// ParseTaintClass enforces a closed enum boundary; unknown or wrong-case values fail closed (#23).
func ParseTaintClass(raw string) (TaintClass, error) {
	switch TaintClass(raw) {
	case TaintNone, TaintRepoPinned, TaintExternal:
		return TaintClass(raw), nil
	default:
		return "", fmt.Errorf("%w: %q", ErrInvalidTaintClass, raw)
	}
}

func (t TaintClass) Rank() int {
	switch t {
	case TaintNone:
		return policy.ClampTaintRank(0)
	case TaintRepoPinned:
		return policy.ClampTaintRank(1)
	case TaintExternal:
		return policy.ClampTaintRank(2)
	default:
		return policy.ClampTaintRank(-1) // unknown taint fails closed to maximum external rank
	}
}

// EscalateTaint enforces monotonic taint progression via machine-verified internal/policy.EscalateTaintRank (#91).
func EscalateTaint(cur, incoming TaintClass) TaintClass {
	cRank := -1
	if _, err := ParseTaintClass(string(cur)); err == nil {
		cRank = cur.Rank()
	}
	iRank := -1
	if _, err := ParseTaintClass(string(incoming)); err == nil {
		iRank = incoming.Rank()
	}
	switch policy.EscalateTaintRank(cRank, iRank) {
	case 0:
		return TaintNone
	case 1:
		return TaintRepoPinned
	default:
		return TaintExternal
	}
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

func ParseActionScope(raw string) (ActionScope, error) {
	switch ActionScope(raw) {
	case ScopeToolCall, ScopeChannelForward, ScopePeerEgress, ScopeSCMIssue, ScopeSCMPush,
		ScopeSCMPR, ScopeSCMMerge, ScopeSCMRelease, ScopeTrustCoreOverride, ScopeMemoryQuarantine:
		return ActionScope(raw), nil
	default:
		return "", fmt.Errorf("%w: %q", ErrInvalidActionScope, raw)
	}
}

type SideEffectClass string

const (
	EffectRead          SideEffectClass = "read"
	EffectWriteLocal    SideEffectClass = "write_local"
	EffectWriteExternal SideEffectClass = "write_external"
	EffectDestructive   SideEffectClass = "destructive"
)

func ParseSideEffectClass(raw string) (SideEffectClass, error) {
	switch SideEffectClass(raw) {
	case EffectRead, EffectWriteLocal, EffectWriteExternal, EffectDestructive:
		return SideEffectClass(raw), nil
	default:
		return "", fmt.Errorf("%w: %q", ErrInvalidSideEffect, raw)
	}
}

func actionFloorBps(scope ActionScope) int {
	if _, err := ParseActionScope(string(scope)); err != nil {
		return policy.TrustCoreOverrideBps // unknown scope fails closed to trust-core ceiling (#23)
	}
	switch scope {
	case ScopeSCMMerge, ScopeSCMRelease:
		return policy.HighRiskBiometricBps
	case ScopeTrustCoreOverride:
		return policy.TrustCoreOverrideBps
	default:
		return 0
	}
}

func baseEffectBps(effect SideEffectClass) int {
	switch effect {
	case EffectRead:
		return 0
	case EffectWriteLocal:
		return policy.WriteLocalWorktreeBps
	case EffectWriteExternal:
		return 4500
	case EffectDestructive:
		return policy.HighRiskBiometricBps
	default:
		return policy.HighRiskBiometricBps // unknown effect fails closed to destructive floor (#23)
	}
}

func IsAutoAllowedRisk(bps int) bool {
	return bps < policy.AutoAllowMaxBps && bps <= policy.MaxRiskBps
}

// ComputeRiskBps computes risk_score_bps in [0, 10000] in exact 1-to-1 correspondence
// with `LeanRein.ApprovalAcl.computeRiskBps` (#23). Unknown taint values default to
// maximum `external` penalty (3000 bps) fail-closed.
func ComputeRiskBps(scope ActionScope, effect SideEffectClass, taint TaintClass, isolatedWorktree bool, sensitiveTarget bool) int {
	base := baseEffectBps(effect)
	penalty := 0
	crossesBoundary := !(effect == EffectRead || (effect == EffectWriteLocal && isolatedWorktree))
	if crossesBoundary {
		switch taint {
		case TaintNone:
			penalty = 0
		case TaintRepoPinned:
			penalty = 1500
		case TaintExternal:
			penalty = 3000
		default:
			penalty = 3000 // fail-closed on unvalidated taint strings (#23)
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

// CanAutoApproveViaPlaybook mirrors `LeanRein.ApprovalAcl.canAutoApproveViaPlaybook` 1-to-1 (#23).
func CanAutoApproveViaPlaybook(enabled bool, taint TaintClass, scope ActionScope) bool {
	if !enabled {
		return false
	}
	if _, err := ParseTaintClass(string(taint)); err != nil || taint == TaintExternal {
		return false
	}
	if _, err := ParseActionScope(string(scope)); err != nil {
		return false
	}
	switch scope {
	case ScopeSCMMerge, ScopeSCMRelease, ScopeTrustCoreOverride:
		return false
	default:
		return true
	}
}

// MaxIdleExpirySec returns the maximum idle expiration window in seconds:
// 15 minutes (900s) for >= 9500 bps critical requests, 2 hours (7200s) otherwise.
func MaxIdleExpirySec(riskBps int) int64 {
	if riskBps >= policy.TrustCoreOverrideBps {
		return policy.DefaultIdleTTLSec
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
	if base == ".env" || strings.HasPrefix(base, ".env.") || base == ".envrc" || strings.HasPrefix(base, ".env-") || strings.HasSuffix(base, ".env") {
		return true
	}
	for _, exact := range []string{".npmrc", ".netrc", ".git-credentials", "api.token"} {
		if base == exact {
			return true
		}
	}
	for _, ext := range []string{".pem", ".key", ".p12", ".pfx", ".sqlite", ".sqlite3", ".db", ".db-wal", ".db-shm"} {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	parts := strings.Split(lower, "/")
	for _, seg := range parts {
		if seg == "secrets" || seg == ".ssh" || seg == ".aws" || seg == ".gnupg" || seg == ".leanrein" {
			return true
		}
	}
	if strings.HasPrefix(lower, ".git/") || lower == ".git" {
		return true
	}
	return false
}
