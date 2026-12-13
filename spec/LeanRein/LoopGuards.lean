/-
  LeanRein v1.19.0 — LoopGuards (#169)
  Single Source of Truth for deterministic loop progression, termination
  measures, and retry/stall bounds across the Critical Domain.
-/

namespace LeanRein.LoopGuards

/-! ## 1. Loop Bound Cliff Constants (SSOT) -/

def maxScanRows      : Nat := 100000
def maxRetryAttempts : Nat := 5

/-! ## 2. Progression & Termination Guards -/

/-- Bounded scan guard: allows the next iteration strictly while `visited < limit`. -/
def canContinueBoundedScan (visited limit : Nat) : Bool :=
  decide (visited < limit)

/-- Progress-guarded scan (e.g. overflow-checked ledger reconciliation): halts immediately
    when `overflowed = true` or when `visited ≥ limit`. -/
def canContinueProgressScan (visited limit : Nat) (overflowed : Bool) : Bool :=
  !overflowed && decide (visited < limit)

/-- Bounded retry guard: allows a retry strictly when the error is retryable and
    `attempt < maxAttempts`. -/
def canRetryStep (attempt maxAttempts : Nat) (retryable : Bool) : Bool :=
  retryable && decide (attempt < maxAttempts)

/-- Unified stall step decision (`0` = continue, `1` = warn, `2` = halt), matching
    `LeanRein.AgentLoop.stall_halts_after_warning` (#128, #169). -/
def loopStepStopCode (stepsWithoutProgress stallWarn stallHalt : Nat) (warned : Bool) : Nat :=
  if stepsWithoutProgress ≥ stallHalt || (stepsWithoutProgress ≥ stallWarn && warned) then
    2
  else if stepsWithoutProgress ≥ stallWarn then
    1
  else
    0

/-- Decreasing termination measure for bounded scans. -/
def scanMeasure (visited limit : Nat) : Nat :=
  limit - visited

/-- Decreasing termination measure for bounded retries. -/
def retryMeasure (attempt maxAttempts : Nat) : Nat :=
  maxAttempts - attempt

/-! ## 3. Executable Differential Trace Models (for 3-way Oracle) -/

def runBoundedScanLoop (visited limit avail : Nat) : Nat :=
  match avail with
  | 0 => visited
  | k + 1 =>
    if canContinueBoundedScan visited limit then
      runBoundedScanLoop (visited + 1) limit k
    else
      visited

def runBoundedScan (limit avail : Nat) : Nat :=
  runBoundedScanLoop 0 limit avail

def runProgressScanLoop (visited limit : Nat) : List Bool → Nat × Bool
  | [] => (visited, false)
  | ov :: rest =>
    if !canContinueProgressScan visited limit false then
      (visited, false)
    else if ov then
      (visited + 1, true)
    else
      runProgressScanLoop (visited + 1) limit rest

def runProgressScan (limit : Nat) (overflowSteps : List Bool) : Nat × Bool :=
  runProgressScanLoop 0 limit overflowSteps

def runRetryTraceLoop (attempt maxAttempts : Nat) : List Bool → Nat × String
  | [] => (attempt, "completed")
  | retryable :: rest =>
    if !retryable then
      (attempt + 1, "halted_non_retryable")
    else if canRetryStep attempt maxAttempts true then
      runRetryTraceLoop (attempt + 1) maxAttempts rest
    else
      (attempt, "max_retries_exceeded")

def runRetryTrace (maxAttempts : Nat) (outcomes : List Bool) : Nat × String :=
  runRetryTraceLoop 0 maxAttempts outcomes

/-! ## 4. Formal Termination & Monotonic Measure Theorems (0 sorry) -/

theorem bounded_scan_measure_decreases (visited limit : Nat)
    (h : canContinueBoundedScan visited limit = true) :
    scanMeasure (visited + 1) limit < scanMeasure visited limit := by
  unfold canContinueBoundedScan at h
  have hlt : visited < limit := of_decide_eq_true h
  unfold scanMeasure
  omega

theorem bounded_scan_terminates (visited limit : Nat) (h : visited ≥ limit) :
    canContinueBoundedScan visited limit = false := by
  unfold canContinueBoundedScan
  exact decide_eq_false (Nat.not_lt_of_ge h)

theorem progress_scan_halts_on_overflow (visited limit : Nat) :
    canContinueProgressScan visited limit true = false := by
  rfl

theorem progress_scan_terminates_at_limit (visited limit : Nat) (overflowed : Bool)
    (h : visited ≥ limit) :
    canContinueProgressScan visited limit overflowed = false := by
  unfold canContinueProgressScan
  have hf : decide (visited < limit) = false := decide_eq_false (Nat.not_lt_of_ge h)
  simp [hf]

theorem retry_measure_decreases (attempt maxAttempts : Nat) (retryable : Bool)
    (h : canRetryStep attempt maxAttempts retryable = true) :
    retryMeasure (attempt + 1) maxAttempts < retryMeasure attempt maxAttempts := by
  unfold canRetryStep at h
  simp only [Bool.and_eq_true] at h
  have hlt : attempt < maxAttempts := of_decide_eq_true h.2
  unfold retryMeasure
  omega

theorem retry_loop_terminates_at_cap (attempt maxAttempts : Nat) (retryable : Bool)
    (h : attempt ≥ maxAttempts) :
    canRetryStep attempt maxAttempts retryable = false := by
  unfold canRetryStep
  have hf : decide (attempt < maxAttempts) = false := decide_eq_false (Nat.not_lt_of_ge h)
  simp [hf]

theorem retry_loop_halts_non_retryable (attempt maxAttempts : Nat) :
    canRetryStep attempt maxAttempts false = false := by
  rfl

theorem stall_step_halts_after_warn_or_cliff (steps stallWarn stallHalt : Nat) (warned : Bool)
    (h : steps ≥ stallHalt ∨ (steps ≥ stallWarn ∧ warned = true)) :
    loopStepStopCode steps stallWarn stallHalt warned = 2 := by
  unfold loopStepStopCode
  rcases h with h1 | ⟨h2, hw⟩
  · have hd : decide (steps ≥ stallHalt) = true := decide_eq_true h1
    simp [hd]
  · have hd : decide (steps ≥ stallWarn) = true := decide_eq_true h2
    simp [hd, hw]

theorem loop_bound_cliffs_positive :
    0 < maxScanRows ∧ 0 < maxRetryAttempts := by
  decide

end LeanRein.LoopGuards
