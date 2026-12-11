// Package run implements the Lean-verified step transition loop (3-tier stall
// detector), DeterminismEnv replay hooks, git worktree step_snapshots rewind,
// and Cross-Family Blind Review orchestration.
package run

import "github.com/tjm8874/LeanRein/internal/policy"

import "time"

type StopReason string

const (
	StopRunning         StopReason = "running"
	StopCompleted       StopReason = "completed"
	StopMaxTurns        StopReason = "max_turns"
	StopMaxToolCalls    StopReason = "max_tool_calls"
	StopBudgetExhausted StopReason = "budget_exhausted"
	StopMaxCollabHops   StopReason = "max_collab_hops_reached"
	StopLoopDetected    StopReason = "loop_detected"
	StopWaitingApproval StopReason = "waiting_approval"
	StopPausedTakeover  StopReason = "paused_takeover"
)

type LoopConfig struct {
	MaxTurns          int
	MaxToolCalls      int
	ConsecutiveLimit  int // default 3
	WindowRepeatLimit int // default 5 (within 10-call window)
	StallWindowSteps  int // default 8
}

func DefaultLoopConfig() LoopConfig {
	return LoopConfig{
		MaxTurns:          24,
		MaxToolCalls:      64,
		ConsecutiveLimit:  3,
		WindowRepeatLimit: 5,
		StallWindowSteps:  8,
	}
}

type LoopState struct {
	TurnsUsed            int
	ToolCallsUsed        int
	ConsecutiveSameCall  int
	WindowSameCall       int
	StepsWithoutProgress int
	TreeCycleDetected    bool
	WarnedOnce           bool
	HumanTakeover        bool
	PendingApprovalID    string `json:"pending_approval_id,omitempty"`
	Stop                 StopReason
}

type StepObs struct {
	ApprovalID       string `json:"approval_id,omitempty"`
	ResumeApprovalID string `json:"resume_approval_id,omitempty"`
	CanaryScore      *int64 `json:"canary_score_bps,omitempty"`
	ModelCompleted   bool
	NewToolCalls     int
	SameAsPrevCall   bool
	WindowMatches    int
	MadeProgress     bool
	TreeCycled       bool
	NeedsApproval    bool
	BudgetOK         bool
}

// StepTransition is the 1-to-1 Go realization of LeanRein.AgentLoop.stepTransition.
func StepTransition(cfg LoopConfig, st LoopState, obs StepObs) LoopState {
	if st.Stop != "" && st.Stop != StopRunning && !policy.CanTransitionRunStatus(string(st.Stop), "running") {
		return st
	}
	if st.Stop != "" && st.Stop != StopRunning {
		return st
	}
	st.Stop = StopRunning
	if st.HumanTakeover {
		st.Stop = StopPausedTakeover
		return st
	}
	if !obs.BudgetOK {
		st.Stop = StopBudgetExhausted
		return st
	}
	if st.TurnsUsed >= cfg.MaxTurns {
		st.Stop = StopMaxTurns
		return st
	}
	if obs.NewToolCalls < 0 || st.ToolCallsUsed > cfg.MaxToolCalls || obs.NewToolCalls > cfg.MaxToolCalls-st.ToolCallsUsed {
		st.Stop = StopMaxToolCalls
		return st
	}
	if obs.ModelCompleted {
		st.TurnsUsed++
		st.Stop = StopCompleted
		return st
	}
	if obs.NeedsApproval {
		st.TurnsUsed++
		st.PendingApprovalID = obs.ApprovalID
		st.Stop = StopWaitingApproval
		return st
	}

	nextConsec := 1
	if obs.SameAsPrevCall {
		nextConsec = st.ConsecutiveSameCall + 1
	}
	nextStall := st.StepsWithoutProgress + 1
	if obs.MadeProgress {
		nextStall = 0
	}
	stallAct := policy.StallAction(nextStall)
	useDefaultStall := cfg.StallWindowSteps == 0 || cfg.StallWindowSteps == policy.StallWarnSteps
	otherLoop := nextConsec >= cfg.ConsecutiveLimit ||
		obs.WindowMatches >= cfg.WindowRepeatLimit ||
		obs.TreeCycled
	stallWarn := (!useDefaultStall && nextStall >= cfg.StallWindowSteps) ||
		(useDefaultStall && stallAct >= 1)
	// (#128) Match LeanRein.AgentLoop.stall_halts_after_warning: halt when StallHaltSteps is reached
	// OR when StallWarnSteps is reached on a run that already received a prior loop warning.
	stallHalt := (!useDefaultStall && nextStall >= cfg.StallWindowSteps && st.WarnedOnce) ||
		(useDefaultStall && (stallAct == 2 || (stallAct == 1 && st.WarnedOnce)))

	st.TurnsUsed++
	st.ToolCallsUsed += obs.NewToolCalls
	st.ConsecutiveSameCall = nextConsec
	st.WindowSameCall = obs.WindowMatches
	st.StepsWithoutProgress = nextStall
	st.TreeCycleDetected = obs.TreeCycled

	if stallHalt || (otherLoop && st.WarnedOnce) {
		st.Stop = StopLoopDetected
		return st
	}
	st.WarnedOnce = st.WarnedOnce || otherLoop || stallWarn
	return st
}

// DeterminismEnv injects Clock, ID generation, and cassette replay responses for reproducible spec-oracle replay (§8.1, #33).
type DeterminismEnv struct {
	Now               func() time.Time
	NewID             func(prefix string) string
	ExternalResponses []string
	ApprovalCancelSeq int
	cassetteIdx       int
}

// NextCassetteResponse replays the next recorded external response deterministically (#33).
func (d *DeterminismEnv) NextCassetteResponse() (string, bool) {
	if d == nil || d.cassetteIdx >= len(d.ExternalResponses) || d.ApprovalCancelSeq > 0 && d.cassetteIdx+1 >= d.ApprovalCancelSeq {
		return "", false
	}
	v := d.ExternalResponses[d.cassetteIdx]
	d.cassetteIdx++
	return v, true
}
