/- Runtime policy. All amounts are integer microdollars. The provider can report
   a cost above the estimate. The service records it in full and exposes debt. -/
namespace LeanRein.Policy

structure Budget where
  limit : Nat
  spent : Nat
  held : Nat
  deriving Repr, BEq

def Budget.available (b : Budget) : Nat := b.limit - (b.spent + b.held)
def Budget.debt (b : Budget) : Nat := b.spent + b.held - b.limit

@[noinline] def canReserve (b : Budget) (estimate : Nat) : Bool :=
  decide (0 < estimate ∧ b.spent + b.held + estimate ≤ b.limit)

theorem canReserve_iff (b : Budget) (n : Nat) :
    canReserve b n = true ↔ 0 < n ∧ b.spent + b.held + n ≤ b.limit := by
  simp [canReserve]

@[noinline] def reserve (b : Budget) (estimate : Nat) : Option Budget :=
  if canReserve b estimate then some { b with held := b.held + estimate } else none

theorem reserve_safe (b b' : Budget) (n : Nat) (h : reserve b n = some b') :
    b'.spent = b.spent ∧ b'.held = b.held + n ∧ 0 < n ∧
    b'.limit = b.limit ∧ b'.spent + b'.held ≤ b'.limit := by
  unfold reserve at h
  split at h
  · rename_i ok
    have facts := (canReserve_iff b n).mp ok
    cases h
    exact ⟨rfl, rfl, facts.1, rfl, by simp only [← Nat.add_assoc]; exact facts.2⟩
  · contradiction

/-- The state machine grants dispatch only to the still unclaimed call. -/
@[noinline] def dispatchable (status phase : String) : Bool :=
  status == "queued" && phase == "reserved"

theorem dispatchable_iff (s p : String) :
    dispatchable s p = true ↔ s = "queued" ∧ p = "reserved" := by
  simp [dispatchable]

theorem terminal_never_dispatched (s p : String)
    (h : s ∈ ["cancelled", "interrupted", "completed", "failed"]) :
    dispatchable s p = false := by
  simp only [List.mem_cons, List.not_mem_nil, or_false] at h
  rcases h with h | h | h | h <;> subst s <;> simp [dispatchable]

inductive Settlement where
  | refund
  | settle (actual : Nat)
  | hold
  deriving Repr, BEq, DecidableEq

/-- A definite failure before any send releases the reservation. Failure to
    observe a bill after a possible send never justifies a refund. -/
@[noinline] def outcome (sent : Bool) (bill : Option Nat) : Settlement :=
  if sent then
    match bill with
    | some actual => .settle actual
    | none => .hold
  else .refund

theorem outcome_spec (sent : Bool) (cost : Option Nat) (n : Nat) :
    (outcome sent cost = .hold ↔ sent = true ∧ cost = none) ∧
    (outcome sent cost = .refund ↔ sent = false) ∧
    (outcome sent cost = .settle n ↔ sent = true ∧ cost = some n) := by
  cases sent <;> cases cost <;> simp [outcome]

structure Posting where
  state : String
  spent : Nat
  held : Nat
  deriving Repr, BEq

@[noinline] def post (estimate : Nat) (sent : Bool) (bill : Option Nat) : Posting :=
  match outcome sent bill with
  | .refund => ⟨"refunded", 0, 0⟩
  | .settle n => ⟨"settled", n, 0⟩
  | .hold => ⟨"reconcile_required", 0, estimate⟩

theorem post_conservation (estimate actual : Nat) :
    (post estimate true none).held = estimate ∧
    (post estimate true none).spent = 0 ∧
    (post estimate true (some actual)).spent = actual ∧
    (post estimate true (some actual)).held = 0 ∧
    (post estimate false none).held = 0 ∧ (post estimate false none).spent = 0 := by
  simp [post, outcome]

/-- Apply only explicitly configured prices when a provider reports usage but
    omits USD. Round a fractional microdollar upwards once per call. -/
@[noinline] def tokenBill (input output inputRate outputRate : Nat) : Nat :=
  (input * inputRate + output * outputRate + 999) / 1000

theorem tokenBill_rounding (i o p q : Nat) :
    i * p + o * q ≤ 1000 * tokenBill i o p q ∧
    1000 * tokenBill i o p q < i * p + o * q + 1000 := by
  unfold tokenBill
  omega

/-- A rounded token estimate cannot contradict a cumulative charge already
    reported for this call. A partial charge is not a substitute for a receipt. -/
@[noinline] def rateBill (lastExplicit : Option Nat) (candidate : Nat) : Option Nat :=
  if lastExplicit.getD 0 ≤ candidate then some candidate else none

theorem rateBill_exact (lastExplicit : Option Nat) (candidate amount : Nat) :
    rateBill lastExplicit candidate = some amount ↔
      lastExplicit.getD 0 ≤ candidate ∧ candidate = amount := by
  by_cases h : lastExplicit.getD 0 ≤ candidate <;> simp [rateBill, h]

theorem rateBill_hold (estimate known candidate : Nat) (h : candidate < known) :
    post estimate true (rateBill (some known) candidate) =
      ⟨"reconcile_required", 0, estimate⟩ := by
  simp [rateBill, Nat.not_le.mpr h, post, outcome]

/-- Only an explicitly supplied lookup capability can be called. -/
@[noinline] def permitted (name : String) (inScope : Bool) : Bool :=
  name == "lookup_context" && inScope

theorem permitted_iff (name : String) (inScope : Bool) :
    permitted name inScope = true ↔ name = "lookup_context" ∧ inScope = true := by
  simp [permitted]

end LeanRein.Policy
