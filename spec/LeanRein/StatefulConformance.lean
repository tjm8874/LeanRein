/-
  LeanRein v1.11.0 — StatefulConformance (#133)
  Clean-room Veil / LeanMachines-inspired stateful transition & crash-recovery
  conformance specification over `SSOTIr.PeerDispatchJointState`.

  Proves over arbitrary finite event traces (`evs : List TraceEvent`):
    1. Strict budget ceiling preservation: `reserved + settled <= cap`
    2. Exact micro-USD conservation: `reserved + settled + refunded = committedTotal`
    3. Zero orphan `reserved` invariant: `reserved > 0 -> joint = .dispatchedReserved /\ activeAmt = reserved`
    4. In-flight post-downgrade confirmation soundness (#127)
    5. Crash-recovery idempotence & zero-orphan guarantee (#129, #131)
-/
import LeanRein.SSOTIr

namespace LeanRein.StatefulConformance

open LeanRein.SSOTIr

structure HarnessTraceState where
  cap            : Nat
  reserved       : Nat
  settled        : Nat
  refunded       : Nat
  committedTotal : Nat
  joint          : PeerDispatchJointState
  activeAmt      : Nat
  egressAllowed  : Bool
  deriving DecidableEq, Repr

inductive TraceEvent where
  | dispatchAtomic (amt : Nat)
  | downgradeEgress
  | restoreEgress
  | confirmSettle (actual : Nat)
  | unknownSettle
  | preSendFail
  | crashAndRecoverExpired
  deriving DecidableEq, Repr

def initTraceState (cap : Nat) (egressAllowed : Bool := true) : HarnessTraceState :=
  { cap := cap
    reserved := 0
    settled := 0
    refunded := 0
    committedTotal := 0
    joint := .none
    activeAmt := 0
    egressAllowed := egressAllowed
  }

/-- Core stateful invariant preserved across every finite trace. -/
def StateInv (s : HarnessTraceState) : Prop :=
  s.reserved + s.settled ≤ s.cap ∧
  s.reserved + s.settled + s.refunded = s.committedTotal ∧
  (s.joint = .dispatchedReserved → s.reserved = s.activeAmt) ∧
  (s.joint ≠ .dispatchedReserved → s.reserved = 0 ∧ s.activeAmt = 0)

/-- Executable 1-step transition function returning `(nextState, accepted)`. -/
def traceStep (s : HarnessTraceState) (ev : TraceEvent) : HarnessTraceState × Bool :=
  match ev with
  | .dispatchAtomic amt =>
    if s.joint == .dispatchedReserved then
      (s, false)
    else if !s.egressAllowed then
      (s, false)
    else if s.settled + amt ≤ s.cap then
      ({ s with
          reserved := amt
          committedTotal := s.committedTotal + amt
          joint := .dispatchedReserved
          activeAmt := amt }, true)
    else
      -- (#100, #131) Atomic budget rejection: effect=failedNoRes, 0 active reservation
      ({ s with joint := .failedNoRes, reserved := 0, activeAmt := 0 }, false)

  | .downgradeEgress =>
    ({ s with egressAllowed := false }, true)

  | .restoreEgress =>
    ({ s with egressAllowed := true }, true)

  | .confirmSettle actual =>
    if s.joint == .dispatchedReserved then
      let bounded := min actual s.activeAmt
      let ret := s.activeAmt - bounded
      ({ s with
          reserved := 0
          settled := s.settled + bounded
          refunded := s.refunded + ret
          joint := .confirmedSettled
          activeAmt := 0 }, true)
    else
      (s, false)

  | .unknownSettle =>
    if s.joint == .dispatchedReserved then
      ({ s with
          reserved := 0
          settled := s.settled + s.activeAmt
          joint := .unknownSettled
          activeAmt := 0 }, true)
    else
      (s, false)

  | .preSendFail =>
    if s.joint == .dispatchedReserved then
      ({ s with
          reserved := 0
          refunded := s.refunded + s.activeAmt
          joint := .preSendRefunded
          activeAmt := 0 }, true)
    else
      (s, false)

  | .crashAndRecoverExpired =>
    if s.joint == .dispatchedReserved then
      ({ s with
          reserved := 0
          settled := s.settled + s.activeAmt
          joint := .reconciledUnknown
          activeAmt := 0 }, true)
    else
      (s, false)

def runTrace (s : HarnessTraceState) (evs : List TraceEvent) : HarnessTraceState :=
  evs.foldl (fun acc ev => (traceStep acc ev).1) s

/-! ## Formal Trace-Level Soundness & Conservation Theorems (0 sorry) -/

theorem stateful_init_inv (cap : Nat) (eg : Bool) :
    StateInv (initTraceState cap eg) := by
  unfold StateInv initTraceState
  dsimp only
  refine ⟨by omega, by omega, ?_, ?_⟩
  · intro h; cases h
  · intro _; exact ⟨rfl, rfl⟩

theorem stateful_step_preserves_invariants (s : HarnessTraceState) (ev : TraceEvent)
    (hInv : StateInv s) :
    StateInv (traceStep s ev).1 := by
  rcases hInv with ⟨hCap, hCons, hDisp, hNotDisp⟩
  cases ev with
  | dispatchAtomic amt =>
    unfold traceStep
    by_cases hJ : s.joint = .dispatchedReserved
    · simp [hJ]; exact ⟨hCap, hCons, hDisp, hNotDisp⟩
    · have hZero := hNotDisp hJ
      have hB : (s.joint == .dispatchedReserved) = false := beq_false_of_ne hJ
      simp only [hB, Bool.false_eq_true, ↓reduceIte]
      by_cases hEg : s.egressAllowed = true
      · simp only [hEg, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        by_cases hFit : s.settled + amt ≤ s.cap
        · simp only [hFit, ↓reduceIte]
          unfold StateInv; dsimp only
          refine ⟨by omega, by omega, ?_, ?_⟩
          · intro _; rfl
          · intro hNe; exact absurd rfl hNe
        · simp only [hFit, ↓reduceIte]
          unfold StateInv; dsimp only
          refine ⟨by omega, by omega, ?_, ?_⟩
          · intro h; cases h
          · intro _; exact ⟨rfl, rfl⟩
      · have hEgF : s.egressAllowed = false := Bool.eq_false_iff.mpr hEg
        simp only [hEgF, Bool.not_false, ↓reduceIte]
        exact ⟨hCap, hCons, hDisp, hNotDisp⟩
  | downgradeEgress =>
    unfold traceStep StateInv
    exact ⟨hCap, hCons, hDisp, hNotDisp⟩
  | restoreEgress =>
    unfold traceStep StateInv
    exact ⟨hCap, hCons, hDisp, hNotDisp⟩
  | confirmSettle actual =>
    unfold traceStep
    by_cases hJ : s.joint = .dispatchedReserved
    · have hR := hDisp hJ
      have hB : (s.joint == .dispatchedReserved) = true := beq_iff_eq.mpr hJ
      simp only [hB, ↓reduceIte]
      unfold StateInv; dsimp only
      refine ⟨by omega, by omega, ?_, ?_⟩
      · intro h; cases h
      · intro _; exact ⟨rfl, rfl⟩
    · have hB : (s.joint == .dispatchedReserved) = false := beq_false_of_ne hJ
      simp only [hB, Bool.false_eq_true, ↓reduceIte]
      exact ⟨hCap, hCons, hDisp, hNotDisp⟩
  | unknownSettle =>
    unfold traceStep
    by_cases hJ : s.joint = .dispatchedReserved
    · have hR := hDisp hJ
      have hB : (s.joint == .dispatchedReserved) = true := beq_iff_eq.mpr hJ
      simp only [hB, ↓reduceIte]
      unfold StateInv; dsimp only
      refine ⟨by omega, by omega, ?_, ?_⟩
      · intro h; cases h
      · intro _; exact ⟨rfl, rfl⟩
    · have hB : (s.joint == .dispatchedReserved) = false := beq_false_of_ne hJ
      simp only [hB, Bool.false_eq_true, ↓reduceIte]
      exact ⟨hCap, hCons, hDisp, hNotDisp⟩
  | preSendFail =>
    unfold traceStep
    by_cases hJ : s.joint = .dispatchedReserved
    · have hR := hDisp hJ
      have hB : (s.joint == .dispatchedReserved) = true := beq_iff_eq.mpr hJ
      simp only [hB, ↓reduceIte]
      unfold StateInv; dsimp only
      refine ⟨by omega, by omega, ?_, ?_⟩
      · intro h; cases h
      · intro _; exact ⟨rfl, rfl⟩
    · have hB : (s.joint == .dispatchedReserved) = false := beq_false_of_ne hJ
      simp only [hB, Bool.false_eq_true, ↓reduceIte]
      exact ⟨hCap, hCons, hDisp, hNotDisp⟩
  | crashAndRecoverExpired =>
    unfold traceStep
    by_cases hJ : s.joint = .dispatchedReserved
    · have hR := hDisp hJ
      have hB : (s.joint == .dispatchedReserved) = true := beq_iff_eq.mpr hJ
      simp only [hB, ↓reduceIte]
      unfold StateInv; dsimp only
      refine ⟨by omega, by omega, ?_, ?_⟩
      · intro h; cases h
      · intro _; exact ⟨rfl, rfl⟩
    · have hB : (s.joint == .dispatchedReserved) = false := beq_false_of_ne hJ
      simp only [hB, Bool.false_eq_true, ↓reduceIte]
      exact ⟨hCap, hCons, hDisp, hNotDisp⟩

theorem stateful_trace_preserves_invariants (evs : List TraceEvent) :
    ∀ s, StateInv s → StateInv (runTrace s evs) := by
  induction evs with
  | nil =>
    intro s h; exact h
  | cons ev rest ih =>
    intro s h
    exact ih (traceStep s ev).1 (stateful_step_preserves_invariants s ev h)

theorem stateful_downgrade_allows_in_flight_confirm (s : HarnessTraceState) (actual : Nat)
    (hJ : s.joint = .dispatchedReserved) :
    let s1 := (traceStep s .downgradeEgress).1
    let res := traceStep s1 (.confirmSettle actual)
    res.2 = true ∧ res.1.joint = .confirmedSettled ∧ res.1.reserved = 0 := by
  have hB : (s.joint == .dispatchedReserved) = true := beq_iff_eq.mpr hJ
  simp [traceStep, hB]

theorem stateful_crash_recovery_zero_orphan_and_idempotent (s : HarnessTraceState)
    (hInv : StateInv s) :
    let s1 := (traceStep s .crashAndRecoverExpired).1
    let s2 := (traceStep s1 .crashAndRecoverExpired).1
    s1.reserved = 0 ∧ s2 = s1 := by
  rcases hInv with ⟨_, _, _, hNotDisp⟩
  by_cases hJ : s.joint = .dispatchedReserved
  · have hB : (s.joint == .dispatchedReserved) = true := beq_iff_eq.mpr hJ
    simp [traceStep, hB]
  · have hB : (s.joint == .dispatchedReserved) = false := beq_false_of_ne hJ
    have hZ := hNotDisp hJ
    simp [traceStep, hB, hZ.1]

-- #240–241. A single immutable effect key, one reservation and a durable
-- dispatch fence. A fenced but unconfirmed send requires reconciliation.
inductive Cut where
  | beforeApproval | afterApproval | afterReserve | beforeCommit
  | beforeSend | afterSend | afterFinalize
  deriving DecidableEq

inductive Durable where
  | volatileOnly | committed | resultRecorded
  deriving DecidableEq

def durability : Cut → Durable
  | .beforeApproval | .afterApproval | .afterReserve | .beforeCommit => .volatileOnly
  | .beforeSend | .afterSend => .committed
  | .afterFinalize => .resultRecorded

def idempotencyFenceOk (d : Durable) : Bool := decide (d = .volatileOnly)

def recover (d : Durable) : Durable :=
  if idempotencyFenceOk d then .resultRecorded else d

theorem recover_retry_idempotent (c : Cut) :
    recover (recover (durability c)) = recover (durability c) ∧
    idempotencyFenceOk (recover (durability c)) = false := by
  cases c <;> decide

def leaseAvailable (expires now : Nat) : Bool := decide (expires < now)

theorem lease_single_winner (now : Nat) :
    leaseAvailable now now = false ∧ leaseAvailable now (now+1) = true ∧
    leaseAvailable (now+120) now = false := by
  simp [leaseAvailable]

-- Unclaimed effects must have neither a worker nor a stale deadline.
def pendingLease (owner expires : Bool) := !owner && !expires

theorem unclaimed_pair (owner expires : Bool) :
    pendingLease owner expires = true ↔ owner = false ∧ expires = false := by
  simp [pendingLease]

-- Only the reservation-bound path is modeled. Unbound legacy rows are separate.
def matchesReceipt (current supplied : String) :=
  !supplied.isEmpty && current == "res:" ++ supplied

theorem stale_receipt_rejected (current supplied : String)
    (h : current ≠ "res:" ++ supplied) : matchesReceipt current supplied = false := by
  simp [matchesReceipt, h]

def samePin (oldSchema newSchema oldClass newClass : String) :=
  oldSchema == newSchema && oldClass == newClass

theorem pin_drift_rejected (a b c d : String) (h : a ≠ b ∨ c ≠ d) :
    samePin a b c d = false := by
  rcases h with h | h <;> simp [samePin, h]

def recoveryRow (line : String) : Option String := do
  let [name, amount, calls, sends] := line.splitOn "," | none
  let value ← amount.toNat?
  let attempts ← calls.toNat?
  let effects ← sends.toNat?
  let cut ← match name with
    | "approvalBefore" => some Cut.beforeApproval
    | "approvalAfter" => some .afterApproval
    | "reserve" => some .afterReserve
    | "commit" => some .beforeCommit
    | "preSend" => some .beforeSend
    | "sent" => some .afterSend
    | "final" => some .afterFinalize
    | _ => none
  let d := durability cut
  let committed := !(idempotencyFenceOk d)
  let confirmed := decide (recover d = .resultRecorded)
  let expectedSends := if cut = .beforeSend then 0 else 1
  let cause := if confirmed then "none" else if cut = .beforeSend then "intent" else "receipt"
  let repeats := attempts - 1
  let review := if effects > 1 then "review" else if repeats > 0 then "absorbed" else "none"
  let outcome := if confirmed then "confirmed,settled" else "reconcile_required,settled_uncancelable_unknown"
  return s!"{committed.toNat},{outcome},{value},{expectedSends},{cause},{repeats},{review}"

end LeanRein.StatefulConformance
