/-
  LeanRein v0.9.5 — AgentLoop
  Formal step state machine, 3-tier loop & semantic-stall detector,
  and collab_chains hop-limit soft checkpoint transition proofs.
-/

namespace LeanRein.AgentLoop

inductive StopReason where
  | running
  | completed
  | maxTurns
  | maxToolCalls
  | budgetExhausted
  | maxCollabHopsReached
  | loopDetected
  | waitingApproval
  | pausedTakeover
  deriving DecidableEq, Repr

structure LoopConfig where
  maxTurns            : Nat
  maxToolCalls        : Nat
  consecutiveLimit    : Nat := 3
  windowRepeatLimit   : Nat := 5
  stallWindowSteps    : Nat := 8
  deriving DecidableEq, Repr

structure LoopState where
  turnsUsed           : Nat
  toolCallsUsed       : Nat
  consecutiveSameCall : Nat
  windowSameCall      : Nat
  stepsWithoutProgress: Nat
  treeCycleDetected   : Bool
  warnedOnce          : Bool
  humanTakeover       : Bool
  stop                : StopReason
  deriving DecidableEq, Repr

structure StepObs where
  modelCompleted      : Bool
  newToolCalls        : Nat
  sameAsPrevCall      : Bool
  windowMatches       : Nat
  madeProgress        : Bool
  treeCycled          : Bool
  needsApproval       : Bool
  budgetOk            : Bool
  deriving DecidableEq, Repr

def isLoopTrigger (cfg : LoopConfig) (consec win stall : Nat) (cycled : Bool) : Bool :=
  decide (consec ≥ cfg.consecutiveLimit) ||
  decide (win ≥ cfg.windowRepeatLimit) ||
  decide (stall ≥ cfg.stallWindowSteps) ||
  cycled

def stepTransition (cfg : LoopConfig) (st : LoopState) (obs : StepObs) : LoopState :=
  if st.stop != .running then
    st
  else if st.humanTakeover then
    { st with stop := .pausedTakeover }
  else if !obs.budgetOk then
    { st with stop := .budgetExhausted }
  else if st.turnsUsed ≥ cfg.maxTurns then
    { st with stop := .maxTurns }
  else if st.toolCallsUsed + obs.newToolCalls > cfg.maxToolCalls then
    { st with stop := .maxToolCalls }
  else if obs.modelCompleted then
    { st with turnsUsed := st.turnsUsed + 1, stop := .completed }
  else if obs.needsApproval then
    { st with turnsUsed := st.turnsUsed + 1, stop := .waitingApproval }
  else
    let nextConsec := if obs.sameAsPrevCall then st.consecutiveSameCall + 1 else 1
    let nextStall  := if obs.madeProgress then 0 else st.stepsWithoutProgress + 1
    let triggered  := isLoopTrigger cfg nextConsec obs.windowMatches nextStall obs.treeCycled
    if triggered && st.warnedOnce then
      { st with
        turnsUsed := st.turnsUsed + 1
        toolCallsUsed := st.toolCallsUsed + obs.newToolCalls
        consecutiveSameCall := nextConsec
        windowSameCall := obs.windowMatches
        stepsWithoutProgress := nextStall
        treeCycleDetected := obs.treeCycled
        stop := .loopDetected }
    else
      { st with
        turnsUsed := st.turnsUsed + 1
        toolCallsUsed := st.toolCallsUsed + obs.newToolCalls
        consecutiveSameCall := nextConsec
        windowSameCall := obs.windowMatches
        stepsWithoutProgress := nextStall
        treeCycleDetected := obs.treeCycled
        warnedOnce := st.warnedOnce || triggered }

def runTrace (cfg : LoopConfig) : LoopState → List StepObs → LoopState
  | st, [] => st
  | st, obs :: rest => runTrace cfg (stepTransition cfg st obs) rest

theorem step_nonrunning_idempotent (cfg : LoopConfig) (st : LoopState) (obs : StepObs)
    (h : st.stop ≠ .running) :
    stepTransition cfg st obs = st := by
  unfold stepTransition
  cases hStop : st.stop <;> simp_all

theorem terminates (cfg : LoopConfig) (st : LoopState) (obs : StepObs)
    (hRun : st.stop = .running) (hBound : st.turnsUsed ≥ cfg.maxTurns) :
    (stepTransition cfg st obs).stop ≠ .running := by
  unfold stepTransition
  simp only [hRun, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte, hBound]
  split
  · dsimp; decide
  · split
    · dsimp; decide
    · dsimp; decide

theorem stall_halts_after_warning (cfg : LoopConfig) (st : LoopState) (obs : StepObs)
    (hRun : st.stop = .running)
    (hNoTakeover : st.humanTakeover = false)
    (hBudget : obs.budgetOk = true)
    (hTurns : st.turnsUsed < cfg.maxTurns)
    (hTools : st.toolCallsUsed + obs.newToolCalls ≤ cfg.maxToolCalls)
    (hNotDone : obs.modelCompleted = false)
    (hNoAppr : obs.needsApproval = false)
    (hWarned : st.warnedOnce = true)
    (hNoProg : obs.madeProgress = false)
    (hStall : st.stepsWithoutProgress + 1 ≥ cfg.stallWindowSteps) :
    (stepTransition cfg st obs).stop = .loopDetected := by
  unfold stepTransition
  have hNotGe : ¬ st.turnsUsed ≥ cfg.maxTurns := Nat.not_le_of_gt hTurns
  have hNotGt : ¬ st.toolCallsUsed + obs.newToolCalls > cfg.maxToolCalls := Nat.not_lt_of_ge hTools
  have hTrig : isLoopTrigger cfg (if obs.sameAsPrevCall then st.consecutiveSameCall + 1 else 1)
                 obs.windowMatches (st.stepsWithoutProgress + 1) obs.treeCycled = true := by
    unfold isLoopTrigger
    have hd : decide (st.stepsWithoutProgress + 1 ≥ cfg.stallWindowSteps) = true :=
      decide_eq_true hStall
    simp [hd]
  simp [hRun, hNoTakeover, hBudget, hNotGe, hNotGt, hNotDone, hNoAppr, hNoProg, hWarned, hTrig]

-- Collab chain hop limit soft transition
inductive ChainStage where
  | scouting | drafting | parallelReview | synthesizing | gateVerifying
  | waitingHumanCheckpoint | completed | aborted
  deriving DecidableEq, Repr

structure CollabChainState where
  stage      : ChainStage
  hopCount   : Nat
  maxHops    : Nat
  spentUsd   : Nat
  reservedUsd: Nat
  budgetUsd  : Nat
  deriving DecidableEq, Repr

def advanceCollabHop (c : CollabChainState) (nextStage : ChainStage) (reserveReq : Nat) : CollabChainState :=
  if c.hopCount ≥ c.maxHops || (c.spentUsd + c.reservedUsd + reserveReq > c.budgetUsd) then
    { c with stage := .waitingHumanCheckpoint }
  else
    { c with stage := nextStage, hopCount := c.hopCount + 1, reservedUsd := c.reservedUsd + reserveReq }

theorem hop_limit_safe_checkpoint (c : CollabChainState) (nextStage : ChainStage) (req : Nat)
    (hHop : c.hopCount ≤ c.maxHops) (hBud : c.spentUsd + c.reservedUsd ≤ c.budgetUsd) :
    let c' := advanceCollabHop c nextStage req
    c'.hopCount ≤ c'.maxHops ∧ c'.spentUsd + c'.reservedUsd ≤ c'.budgetUsd := by
  dsimp only
  unfold advanceCollabHop
  split
  · dsimp; exact ⟨hHop, hBud⟩
  · rename_i hCond
    simp only [Bool.or_eq_true, decide_eq_true_eq, not_or] at hCond
    dsimp
    omega

end LeanRein.AgentLoop
