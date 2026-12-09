/-
  LeanRein v0.9.5 — BudgetLedger
  6-tier budget reservation (settled + unsettled reserved <= ceiling)
  and subscription plan_quota_windows 80%/95% evacuation proofs.
-/

namespace LeanRein.BudgetLedger

structure TierBudget where
  cap      : Nat
  spent    : Nat
  reserved : Nat
  deriving DecidableEq, Repr

def TierBudget.invariant (b : TierBudget) : Prop :=
  b.spent + b.reserved ≤ b.cap

structure SixTierLedger where
  ownerDaily        : TierBudget
  projectDaily      : TierBudget
  automationPerFire : TierBudget
  chainMax          : TierBudget
  runMax            : TierBudget
  stepMax           : TierBudget
  deriving DecidableEq, Repr

def SixTierLedger.invariant (L : SixTierLedger) : Prop :=
  L.ownerDaily.invariant ∧
  L.projectDaily.invariant ∧
  L.automationPerFire.invariant ∧
  L.chainMax.invariant ∧
  L.runMax.invariant ∧
  L.stepMax.invariant

def tryReserveTier (b : TierBudget) (req : Nat) : Option TierBudget :=
  if b.spent + b.reserved + req ≤ b.cap then
    some { b with reserved := b.reserved + req }
  else
    none

def settleTier (b : TierBudget) (reservedAmt actualAmt : Nat) : TierBudget :=
  let clampedActual := Nat.min actualAmt reservedAmt
  if reservedAmt ≤ b.reserved then
    { b with
      spent := b.spent + clampedActual
      reserved := b.reserved - reservedAmt }
  else
    b

def tryReserveSix (L : SixTierLedger) (req : Nat) : Option SixTierLedger := do
  let t1 ← tryReserveTier L.ownerDaily req
  let t2 ← tryReserveTier L.projectDaily req
  let t3 ← tryReserveTier L.automationPerFire req
  let t4 ← tryReserveTier L.chainMax req
  let t5 ← tryReserveTier L.runMax req
  let t6 ← tryReserveTier L.stepMax req
  pure { ownerDaily := t1, projectDaily := t2, automationPerFire := t3
       , chainMax := t4, runMax := t5, stepMax := t6 }

theorem reserve_tier_preserves (b b' : TierBudget) (req : Nat)
    (h : tryReserveTier b req = some b') :
    b'.invariant := by
  unfold tryReserveTier at h
  split at h
  · rename_i hLe
    injection h with hEq
    subst hEq
    unfold TierBudget.invariant
    dsimp
    omega
  · contradiction

theorem settle_tier_preserves (b : TierBudget) (resAmt actAmt : Nat)
    (hInv : b.invariant) :
    (settleTier b resAmt actAmt).invariant := by
  unfold settleTier TierBudget.invariant at *
  split
  · dsimp
    have hMin : Nat.min actAmt resAmt ≤ resAmt := Nat.min_le_right _ _
    omega
  · exact hInv

theorem no_overspend (L L' : SixTierLedger) (req : Nat)
    (h : tryReserveSix L req = some L') :
    L'.invariant := by
  unfold tryReserveSix at h
  cases h1 : tryReserveTier L.ownerDaily req <;> simp [h1] at h
  cases h2 : tryReserveTier L.projectDaily req <;> simp [h2] at h
  cases h3 : tryReserveTier L.automationPerFire req <;> simp [h3] at h
  cases h4 : tryReserveTier L.chainMax req <;> simp [h4] at h
  cases h5 : tryReserveTier L.runMax req <;> simp [h5] at h
  cases h6 : tryReserveTier L.stepMax req <;> simp [h6] at h
  subst h
  exact ⟨ reserve_tier_preserves _ _ _ h1
        , reserve_tier_preserves _ _ _ h2
        , reserve_tier_preserves _ _ _ h3
        , reserve_tier_preserves _ _ _ h4
        , reserve_tier_preserves _ _ _ h5
        , reserve_tier_preserves _ _ _ h6 ⟩

theorem parallel_unsettled_blocks_overrun :
    let b0 : TierBudget := { cap := 100, spent := 0, reserved := 60 }
    tryReserveTier b0 60 = none := rfl

inductive QuotaAction where
  | proceed
  | blockNewFactoryBatch
  | checkpointAndEvacuate
  deriving DecidableEq, Repr

def evaluateQuotaWindow (usedBps : Nat) : QuotaAction :=
  if usedBps ≥ 9500 then .checkpointAndEvacuate
  else if usedBps ≥ 8000 then .blockNewFactoryBatch
  else .proceed

theorem quota_evacuates_before_exhaustion (usedBps : Nat) (h : usedBps ≥ 9500) :
    evaluateQuotaWindow usedBps = .checkpointAndEvacuate := by
  unfold evaluateQuotaWindow
  simp [h]

-- (#36) Inference settlement outcome conservation: unknown outcome never refunds reserved budget
inductive DispatchOutcome where
  | confirmed
  | preSendFailed
  | dispatchedUnknown
  deriving DecidableEq, Repr

def settledAmountForOutcome (reserved actual : Nat) : DispatchOutcome → Nat
  | .confirmed         => Nat.min actual reserved
  | .preSendFailed     => 0
  | .dispatchedUnknown => reserved

theorem unknown_outcome_no_refund_and_conserves (reserved actual : Nat) (o : DispatchOutcome) :
    settledAmountForOutcome reserved actual o ≤ reserved ∧
    settledAmountForOutcome reserved actual .dispatchedUnknown = reserved ∧
    settledAmountForOutcome reserved actual .preSendFailed = 0 := by
  refine ⟨?_, rfl, rfl⟩
  cases o with
  | confirmed => exact Nat.min_le_right _ _
  | preSendFailed => exact Nat.zero_le _
  | dispatchedUnknown => exact Nat.le_refl _

-- (#89) Tier 3 automation DB cap strictly clamps caller-supplied cap downward
def clampPositiveCap (dbCap callerCap : Nat) : Nat :=
  if dbCap > 0 && callerCap > 0 then Nat.min dbCap callerCap
  else if dbCap > 0 then dbCap
  else callerCap

theorem tier3_automation_cap_clamps_down (dbCap callerCap : Nat) (hPos : dbCap > 0) :
    clampPositiveCap dbCap callerCap ≤ dbCap := by
  unfold clampPositiveCap
  by_cases hc : callerCap > 0
  · simp [hPos, hc, Nat.min_le_left]
  · simp [hPos, hc]

end LeanRein.BudgetLedger
