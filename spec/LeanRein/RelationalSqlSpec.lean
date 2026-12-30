/-
  LeanRein v1.11.0 — RelationalSqlSpec (#133)
  Clean-room SeQLean-inspired relational algebra specification of LeanRein's
  core SQLite queries (`WITH RECURSIVE anc` fork taint CTE & `usage_ledger`
  budget summary aggregation) over finite table relations.
-/
import LeanRein.SSOTIr

namespace LeanRein.RelationalSqlSpec

open LeanRein.SSOTIr

/-! ## 1. Finite Table Row Models -/

structure SessionRow where
  id              : String
  parentSessionId : Option String
  forkedAtEventId : Option Nat
  deriving DecidableEq, Repr

structure EventRow where
  eventId    : Nat
  sessionId  : String
  taintClass : String
  deriving DecidableEq, Repr

structure AncRow where
  sid    : String
  maxSeq : Nat
  deriving DecidableEq, Repr

inductive LedgerRowState where
  | reserved
  | settled
  | settledUncancelableUnknown
  | refunded
  deriving DecidableEq, Repr

structure UsageRow where
  resId           : String
  state           : LedgerRowState
  reservedMicro   : Nat
  settledMicro    : Nat
  deriving DecidableEq, Repr

/-! ## 2. Relational Algebra for `WITH RECURSIVE anc` Fork Taint CTE -/

def maxNatSentinel : Nat := 9223372036854775807

/-- Finite recursive closure mirroring SQLite:
    `WITH RECURSIVE anc(sid, max_seq, d) AS (...)` -/
def ancStep (sessions : List SessionRow) (cur : AncRow) : Option AncRow :=
  match sessions.find? (fun s => s.id == cur.sid) with
  | some s =>
    match s.parentSessionId, s.forkedAtEventId with
    | some pid, some f => some { sid := pid, maxSeq := min cur.maxSeq f }
    | _, _ => none
  | none => none

def ancClosure (sessions : List SessionRow) (startSid : String) (fuel : Nat) : List AncRow :=
  let rec go (rem : Nat) (cur : AncRow) (acc : List AncRow) : List AncRow :=
    match rem with
    | 0 => acc
    | n + 1 =>
      match ancStep sessions cur with
      | some nxt => go n nxt (acc ++ [nxt])
      | none     => acc
  let seed : AncRow := { sid := startSid, maxSeq := maxNatSentinel }
  go fuel seed [seed]

/-- A missing cutoff stops recursion without dropping the current session. -/
theorem null_cutoff_keeps_leaf (sessions : List SessionRow) (leaf parent : String) (fuel : Nat)
    (h : sessions.find? (fun s => s.id == leaf) = some ⟨leaf, some parent, none⟩) :
    ancClosure sessions leaf fuel = [⟨leaf, maxNatSentinel⟩] := by
  cases fuel <;> simp [ancClosure, ancClosure.go, ancStep, h]

/-- Relational join + selection + MAX aggregation mirroring SQLite fork taint query:
    `SELECT COALESCE(MAX(taintRank(e.taint_class)), 0) FROM events e JOIN anc ON e.session_id = anc.sid WHERE e.event_id <= anc.max_seq` -/
def sqlForkTaintQuery (sessions : List SessionRow) (events : List EventRow) (leafSid : String) (fuel : Nat) : Nat :=
  let ancs := ancClosure sessions leafSid fuel
  let visibleRanks : List Nat :=
    events.flatMap (fun e =>
      if ancs.any (fun a => a.sid == e.sessionId && e.eventId ≤ a.maxSeq) then
        [taintRankOf e.taintClass]
      else
        [])
  visibleRanks.foldl max 0

theorem null_cutoff_local_event (sessions : List SessionRow) (leaf parent tc : String) (fuel eid : Nat)
    (h : sessions.find? (fun s => s.id == leaf) = some ⟨leaf, some parent, none⟩)
    (bound : eid ≤ maxNatSentinel) :
    sqlForkTaintQuery sessions [⟨eid, leaf, tc⟩] leaf fuel = taintRankOf tc := by
  simp [sqlForkTaintQuery, null_cutoff_keeps_leaf sessions leaf parent fuel h, bound]

/-! ## 3. Relational Algebra for `usage_ledger` Budget Aggregation -/

structure UsageSummary where
  totalReserved  : Nat
  totalSettled   : Nat
  totalRefunded  : Nat
  totalCommitted : Nat
  deriving DecidableEq, Repr

def usageRowWellFormed (r : UsageRow) : Prop :=
  match r.state with
  | .reserved                   => r.settledMicro = 0
  | .settled                    => r.settledMicro ≤ r.reservedMicro
  | .settledUncancelableUnknown => r.settledMicro = r.reservedMicro
  | .refunded                   => r.settledMicro = 0

def stateName : LedgerRowState → String
  | .reserved => "reserved"
  | .settled => "settled"
  | .settledUncancelableUnknown => "settled_uncancelable_unknown"
  | .refunded => "refunded"

theorem amount_exact (r : UsageRow) :
    validAmount (stateName r.state) r.reservedMicro r.settledMicro = true ↔ usageRowWellFormed r := by
  rcases r with ⟨id, state, cap, paid⟩
  cases state <;> simp [validAmount, amountRule, stateName, usageRowWellFormed] <;> omega

theorem update_preserves_authorization (old new : UsageRow)
    (h : validAmountUpdate (stateName old.state) old.reservedMicro old.settledMicro
      (stateName new.state) new.reservedMicro new.settledMicro = true) :
    new.reservedMicro = old.reservedMicro ∧ usageRowWellFormed new := by
  simp only [validAmountUpdate, Bool.and_eq_true, beq_iff_eq, amount_exact] at h
  exact ⟨h.1.1.symm, h.2⟩

theorem unknown_charges_original (old new : UsageRow)
    (h : validAmountUpdate (stateName old.state) old.reservedMicro old.settledMicro
      (stateName new.state) new.reservedMicro new.settledMicro = true)
    (hs : new.state = .settledUncancelableUnknown) :
    new.settledMicro = old.reservedMicro := by
  obtain ⟨hc, hw⟩ := update_preserves_authorization old new h
  simp [usageRowWellFormed, hs, hc] at hw
  exact hw

def sqlPaid (r : UsageRow) : Nat :=
  match r.state with
  | .settled | .settledUncancelableUnknown => r.settledMicro
  | _ => 0

theorem paid_contribution (r : UsageRow) (hw : usageRowWellFormed r) :
    (sqlPaid r) = r.settledMicro := by
  cases hs : r.state <;> simp [sqlPaid, usageRowWellFormed, hs] at hw ⊢ <;> omega

-- Operation, table, trigger input and validation obligation for Gate 2.
structure Profile where
  name : String
  relation : String
  operations : List String
  columns : List String
  validation : String

def profiles : List Profile := [
  ⟨"soft_delete_scrub_and_fts", "topic_share_items", ["INSERT","UPDATE","UPSERT","DELETE"],
    ["excerpt_text","scrubbed_tombstone","artifact_id"], "clean-and-unindexed"⟩,
  ⟨"null_or_empty_parent_boundary", "sessions", ["SELECT","INSERT","UPDATE","UPSERT","DELETE"],
    ["parent_session_id","forked_at_event_id"], "preserve-empty-id"⟩,
  ⟨"ledger_well_formed_status_bounds", "usage_ledger", ["INSERT","UPDATE","UPSERT"],
    ["state","reserved_micro_usd","settled_micro_usd"], "usageRowWellFormed"⟩,
  ⟨"trigger_abort_rollback_scope", "usage_ledger", ["INSERT","UPDATE","UPSERT"],
    ["state","reserved_micro_usd","settled_micro_usd"], "statement-abort"⟩]

def usageVectors := ["reserved","settled","settled_uncancelable_unknown","refunded"] |>.flatMap fun state =>
  (List.range 3).flatMap fun cap => (List.range 4).map fun paid =>
    s!"{state}|{cap}|{paid}|{validAmount state cap paid}"

def sqlUsageSummaryQuery (rows : List UsageRow) : UsageSummary :=
  rows.foldl (fun acc r =>
    match r.state with
    | .reserved =>
      { acc with
          totalReserved  := acc.totalReserved + r.reservedMicro
          totalCommitted := acc.totalCommitted + r.reservedMicro }
    | .settled =>
      { acc with
          totalSettled   := acc.totalSettled + r.settledMicro
          totalRefunded  := acc.totalRefunded + (r.reservedMicro - r.settledMicro)
          totalCommitted := acc.totalCommitted + r.reservedMicro }
    | .settledUncancelableUnknown =>
      { acc with
          totalSettled   := acc.totalSettled + r.settledMicro
          totalCommitted := acc.totalCommitted + r.reservedMicro }
    | .refunded =>
      { acc with
          totalRefunded  := acc.totalRefunded + r.reservedMicro
          totalCommitted := acc.totalCommitted + r.reservedMicro }
  ) { totalReserved := 0, totalSettled := 0, totalRefunded := 0, totalCommitted := 0 }

/-! ## 4. Formal Relational SQL Equivalence & Conservation Theorems (0 sorry) -/

private theorem foldl_max_ge_init (xs : List Nat) (init : Nat) :
    init ≤ xs.foldl max init := by
  induction xs generalizing init with
  | nil => exact Nat.le_refl init
  | cons x rest ih =>
    simp only [List.foldl_cons]
    exact Nat.le_trans (Nat.le_max_left init x) (ih (max init x))

private theorem foldl_max_monotone (xs : List Nat) {a b : Nat} (hab : a ≤ b) :
    xs.foldl max a ≤ xs.foldl max b := by
  induction xs generalizing a b with
  | nil => exact hab
  | cons x rest ih =>
    simp only [List.foldl_cons]
    apply ih
    omega

/-- Appending any event to `events` can never decrease `sqlForkTaintQuery` (taint monotonicity). -/
theorem relational_fork_cte_monotone (sessions : List SessionRow) (events : List EventRow)
    (newEv : EventRow) (leafSid : String) (fuel : Nat) :
    sqlForkTaintQuery sessions events leafSid fuel ≤
    sqlForkTaintQuery sessions (events ++ [newEv]) leafSid fuel := by
  unfold sqlForkTaintQuery
  simp only [List.flatMap_append, List.foldl_append]
  exact foldl_max_ge_init _ _

/-- Point-in-time fork isolation: an event on a parent session with `eventId > forkedAtEventId`
    is never visible to a direct child session. -/
theorem relational_fork_point_in_time_isolated :
    let sessions : List SessionRow :=
      [ { id := "s1", parentSessionId := none, forkedAtEventId := none }
      , { id := "s2", parentSessionId := some "s1", forkedAtEventId := some 1 }
      ]
    let events : List EventRow :=
      [ { eventId := 1, sessionId := "s1", taintClass := "none" }
      , { eventId := 2, sessionId := "s1", taintClass := "external" }
      ]
    sqlForkTaintQuery sessions events "s2" 4 = 0 ∧
    sqlForkTaintQuery sessions events "s1" 4 = 2 := by
  decide

private theorem usage_summary_foldl_conserves (rows : List UsageRow)
    (hWf : ∀ r ∈ rows, usageRowWellFormed r) :
    ∀ acc : UsageSummary,
      acc.totalReserved + acc.totalSettled + acc.totalRefunded = acc.totalCommitted →
      let out := rows.foldl (fun a r =>
        match r.state with
        | .reserved =>
          { a with totalReserved := a.totalReserved + r.reservedMicro, totalCommitted := a.totalCommitted + r.reservedMicro }
        | .settled =>
          { a with totalSettled := a.totalSettled + r.settledMicro, totalRefunded := a.totalRefunded + (r.reservedMicro - r.settledMicro), totalCommitted := a.totalCommitted + r.reservedMicro }
        | .settledUncancelableUnknown =>
          { a with totalSettled := a.totalSettled + r.settledMicro, totalCommitted := a.totalCommitted + r.reservedMicro }
        | .refunded =>
          { a with totalRefunded := a.totalRefunded + r.reservedMicro, totalCommitted := a.totalCommitted + r.reservedMicro }) acc
      out.totalReserved + out.totalSettled + out.totalRefunded = out.totalCommitted := by
  induction rows with
  | nil =>
    intro acc h; exact h
  | cons r rest ih =>
    intro acc h
    have hr := hWf r (by simp)
    have hrest : ∀ x ∈ rest, usageRowWellFormed x := fun x hx => hWf x (by simp [hx])
    simp only [List.foldl_cons]
    apply ih hrest
    cases hs : r.state <;> simp [usageRowWellFormed, hs] at hr ⊢ <;> omega

/-- Exact conservation of `sqlUsageSummaryQuery` across all well-formed `usage_ledger` tables:
    `totalReserved + totalSettled + totalRefunded = totalCommitted` (and `totalReserved + totalSettled <= totalCommitted`). -/
theorem relational_usage_summary_conserves (rows : List UsageRow)
    (hWf : ∀ r ∈ rows, usageRowWellFormed r) :
    let s := sqlUsageSummaryQuery rows
    s.totalReserved + s.totalSettled + s.totalRefunded = s.totalCommitted ∧
    s.totalReserved + s.totalSettled ≤ s.totalCommitted := by
  have h := usage_summary_foldl_conserves rows hWf
    { totalReserved := 0, totalSettled := 0, totalRefunded := 0, totalCommitted := 0 } rfl
  dsimp only [sqlUsageSummaryQuery]
  exact ⟨h, by omega⟩

/-! ## 5. Multi-Table `monus` Conservation (`usage_ledger ⋈ external_effects ⋈ collab_chains`, #145) -/

structure ChainRow where
  chainId       : String
  reservedMicro : Nat
  spentMicro    : Nat
  budgetMicro   : Nat
  deriving DecidableEq, Repr

structure EffectRow where
  effectId     : String
  receiptResId : Option String
  status       : String
  deriving DecidableEq, Repr

def chainMonusRelease (c : ChainRow) (res settled : Nat) : ChainRow :=
  { c with
      reservedMicro := c.reservedMicro - res
      spentMicro    := c.spentMicro + settled }

/-- Multi-table `monus` conservation (#145, clean-room `provenance-lean` inspiration):
    releasing a backed reservation `res ≤ c.reservedMicro` via `Nat.sub` (monus) and crediting
    `settled ≤ res` conserves total committed balance and never exceeds `c.budgetMicro`. -/
theorem multitable_chain_monus_conserves (c : ChainRow) (res settled : Nat)
    (hRes : res ≤ c.reservedMicro) (hSet : settled ≤ res)
    (hCap : c.reservedMicro + c.spentMicro ≤ c.budgetMicro) :
    let c' := chainMonusRelease c res settled
    c'.reservedMicro + c'.spentMicro + (res - settled) = c.reservedMicro + c.spentMicro ∧
    c'.reservedMicro + c'.spentMicro ≤ c.budgetMicro := by
  dsimp only [chainMonusRelease]
  omega

def jointRowConsistent (effects : List EffectRow) (u : UsageRow) : Prop :=
  ∀ e ∈ effects, e.receiptResId = some u.resId →
    (e.status = "confirmed" ∨ e.status = "reconcile_required") →
    u.state ≠ .refunded

/-- Ledger INSERT/UPDATE validates the post-image against every existing effect. -/
def permitsJointWrite (e : EffectRow) (u : UsageRow) : Bool :=
  SSOTIr.jointAllowed e.status (e.receiptResId == some u.resId) (decide (u.state = .refunded))

theorem joint_write_sound (e : EffectRow) (u : UsageRow)
    (h : permitsJointWrite e u = true) (link : e.receiptResId = some u.resId)
    (bad : e.status = "confirmed" ∨ e.status = "reconcile_required") : u.state ≠ .refunded := by
  intro refund
  rcases bad with a | a <;> simp [permitsJointWrite, SSOTIr.jointAllowed, SSOTIr.nonRefundable,
    link, refund, a] at h

theorem ledger_write_preserves_joint (es : List EffectRow) (next : UsageRow)
    (check : es.all (fun e => permitsJointWrite e next) = true) : jointRowConsistent es next := by
  intro e he
  exact joint_write_sound e next (List.all_eq_true.mp check e he)

/-- The old row has been removed. Recheck the new image for a receipt-only
    write just as for a status change. Unchanged rows inherit the invariant. -/
theorem effect_write_preserves_joint (rest : List EffectRow) (next : EffectRow) (u : UsageRow)
    (prev : jointRowConsistent rest u) (check : permitsJointWrite next u = true) :
    jointRowConsistent (next :: rest) u := by
  intro e he
  rcases List.mem_cons.mp he with rfl | hr
  · exact joint_write_sound e u check
  · exact prev e hr

/-- Multi-table joint consistency (#145): no `usage_ledger` row linked to a `confirmed`
    or `reconcile_required` `external_effects` row may enter the `refunded` state. -/
theorem multitable_confirmed_effect_no_refund_ledger
    (effects : List EffectRow) (u : UsageRow)
    (hJoint : jointRowConsistent effects u)
    (e : EffectRow) (he : e ∈ effects) (hLink : e.receiptResId = some u.resId)
    (hStatus : e.status = "confirmed" ∨ e.status = "reconcile_required") :
    u.state ≠ .refunded :=
  hJoint e he hLink hStatus

/-! ## 6. Ordered Keyset Cursor Pagination Equivalence (SQLution Order Semantics, #170/#175) -/

/-- Projection of a `sessions` / `runs` index row onto its strict total-order tie-break key
    mirroring `ORDER BY updated_at DESC, id ASC`. -/
structure KeysetRow where
  updatedAt : Nat
  id        : String
  deriving DecidableEq, Repr

/-- Strict total order matching `ORDER BY updated_at DESC, id ASC`. -/
def keysetLt (a b : KeysetRow) : Bool :=
  decide (b.updatedAt < a.updatedAt) || (a.updatedAt == b.updatedAt && decide (a.id < b.id))

/-- Witness that a finite list of rows is strictly ascending in `keysetLt` order
    (equivalently, strictly ordered under `ORDER BY updated_at DESC, id ASC` with unique PK `id`). -/
def isStrictlySorted : List KeysetRow → Prop
  | []           => True
  | [_]          => True
  | a :: b :: rs => keysetLt a b = true ∧ isStrictlySorted (b :: rs)

/-- Keyset cursor filter mirroring `WHERE updated_at < cur.updated_at OR (updated_at = cur.updated_at AND id > cur.id)`. -/
def keysetAfter (cur : KeysetRow) (rows : List KeysetRow) : List KeysetRow :=
  rows.filter (fun r => keysetLt cur r)

/-- Single bounded keyset page mirroring `LIMIT (limit + 1)` with `has_more` peek. -/
def keysetPage (rows : List KeysetRow) (cur : Option KeysetRow) (limit : Nat) :
    List KeysetRow × Option KeysetRow :=
  let eligible := match cur with
    | none   => rows
    | some c => keysetAfter c rows
  let page := eligible.take limit
  let nextCur := if eligible.length > limit then page.getLast? else none
  (page, nextCur)

/-- Repeatedly traverse pages via `nextCur` until `nextCur = none` (bounded by fuel). -/
def collectKeysetPages (rows : List KeysetRow) (limit : Nat) :
    Nat → Option KeysetRow → List KeysetRow
  | 0, _         => []
  | fuel + 1, cur =>
    let (page, nextCur) := keysetPage rows cur limit
    match nextCur with
    | none    => page
    | some nc => page ++ collectKeysetPages rows limit fuel (some nc)

theorem keysetLt_irrefl (a : KeysetRow) : keysetLt a a = false := by
  unfold keysetLt
  have h2 : decide (a.id < a.id) = false := decide_eq_false (fun h => Std.lt_irrefl h)
  simp [h2]

theorem keysetLt_trans {a b c : KeysetRow}
    (hab : keysetLt a b = true) (hbc : keysetLt b c = true) :
    keysetLt a c = true := by
  unfold keysetLt at hab hbc ⊢
  simp only [Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hab hbc ⊢
  rcases hab with h1 | ⟨heq1, hid1⟩
  · rcases hbc with h2 | ⟨heq2, _⟩
    · exact Or.inl (Nat.lt_trans h2 h1)
    · exact Or.inl (heq2 ▸ h1)
  · rcases hbc with h2 | ⟨heq2, hid2⟩
    · exact Or.inl (heq1 ▸ h2)
    · exact Or.inr ⟨heq1.trans heq2, Trans.trans hid1 hid2⟩

private theorem strictlySorted_tail {x : KeysetRow} {xs : List KeysetRow}
    (h : isStrictlySorted (x :: xs)) : isStrictlySorted xs := by
  cases xs with
  | nil => trivial
  | cons y ys => exact h.2

private theorem strictlySorted_head_lt_all {x : KeysetRow} {xs : List KeysetRow}
    (h : isStrictlySorted (x :: xs)) : ∀ y ∈ xs, keysetLt x y = true := by
  induction xs generalizing x with
  | nil => intro y hy; simp at hy
  | cons z zs ih =>
    intro y hy
    rcases List.mem_cons.mp hy with rfl | hmem
    · exact h.1
    · exact keysetLt_trans h.1 (ih h.2 y hmem)

private theorem filter_all_true {α : Type} (p : α → Bool) (xs : List α)
    (h : ∀ x ∈ xs, p x = true) : xs.filter p = xs := by
  induction xs with
  | nil => rfl
  | cons a as ih =>
    have ha : p a = true := h a (by simp)
    have has : ∀ x ∈ as, p x = true := fun x hx => h x (by simp [hx])
    simp [ha, ih has]

private theorem filter_all_false {α : Type} (p : α → Bool) (xs : List α)
    (h : ∀ x ∈ xs, p x = false) : xs.filter p = [] := by
  induction xs with
  | nil => rfl
  | cons a as ih =>
    have ha : p a = false := h a (by simp)
    have has : ∀ x ∈ as, p x = false := fun x hx => h x (by simp [hx])
    simp [ha, ih has]

private theorem keysetLt_asymm {a b : KeysetRow} (h : keysetLt a b = true) :
    keysetLt b a = false := by
  cases hba : keysetLt b a
  · rfl
  · exfalso
    have hcontra := keysetLt_trans h hba
    rw [keysetLt_irrefl] at hcontra
    contradiction

private theorem strictlySorted_drop {xs : List KeysetRow} (h : isStrictlySorted xs) (n : Nat) :
    isStrictlySorted (xs.drop n) := by
  induction xs generalizing n with
  | nil => simp [isStrictlySorted]
  | cons x xs ih =>
    cases n with
    | zero => exact h
    | succ k => exact ih (strictlySorted_tail h) k

private theorem keysetAfter_last_of_take_eq_drop (rows : List KeysetRow) (limit : Nat)
    (hSorted : isStrictlySorted rows) (hLim : 0 < limit) (hMore : rows.length > limit) :
    ∃ c, (rows.take limit).getLast? = some c ∧ keysetAfter c rows = rows.drop limit := by
  induction rows generalizing limit with
  | nil => simp at hMore
  | cons x xs ih =>
    cases limit with
    | zero => omega
    | succ k =>
      cases k with
      | zero =>
        refine ⟨x, by simp, ?_⟩
        unfold keysetAfter
        simp only [List.filter_cons, keysetLt_irrefl, Bool.false_eq_true, ↓reduceIte, List.drop_succ_cons, List.drop_zero]
        exact filter_all_true _ xs (strictlySorted_head_lt_all hSorted)
      | succ m =>
        have hMore' : xs.length > m + 1 := by simp at hMore; omega
        have hSorted' : isStrictlySorted xs := strictlySorted_tail hSorted
        rcases ih (m + 1) hSorted' (by omega) hMore' with ⟨c, hLast, hAfter⟩
        have hTakeNe : (xs.take (m + 1)) ≠ [] := by
          intro hNil
          rw [hNil] at hLast
          simp at hLast
        have hLastCons : ((x :: xs).take (m + 2)).getLast? = some c := by
          simp only [List.take_succ_cons]
          cases hT : xs.take (m + 1) with
          | nil => exact absurd hT hTakeNe
          | cons y ys =>
            rw [hT] at hLast
            simpa [List.getLast?_cons_cons] using hLast
        have hcMem : c ∈ xs := by
          have hcInTake : c ∈ xs.take (m + 1) := List.mem_of_getLast? hLast
          exact List.mem_of_mem_take hcInTake
        have hxc : keysetLt x c = true := strictlySorted_head_lt_all hSorted c hcMem
        have hcx : keysetLt c x = false := keysetLt_asymm hxc
        refine ⟨c, hLastCons, ?_⟩
        unfold keysetAfter at hAfter ⊢
        simp [hcx, hAfter]

private theorem filter_comp_of_imp {α : Type} (p q : α → Bool) (xs : List α)
    (hImp : ∀ x ∈ xs, p x = true → q x = true) :
    xs.filter p = (xs.filter q).filter p := by
  induction xs with
  | nil => rfl
  | cons a as ih =>
    have hTail : ∀ x ∈ as, p x = true → q x = true := fun x hx hp => hImp x (by simp [hx]) hp
    cases hpa : p a
    · cases hqa : q a <;> simp [hpa, hqa, ih hTail]
    · have hqa : q a = true := hImp a (by simp) hpa
      simp [hpa, hqa, ih hTail]

private theorem collectKeysetPages_suffix (rows : List KeysetRow) (limit : Nat)
    (hLim : 0 < limit) :
    ∀ (fuel : Nat) (suffix : List KeysetRow) (cur : Option KeysetRow),
      (match cur with | none => rows | some c => keysetAfter c rows) = suffix →
      isStrictlySorted suffix →
      suffix.length < fuel →
      collectKeysetPages rows limit fuel cur = suffix := by
  intro fuel
  induction fuel with
  | zero =>
    intro suffix cur _ _ hFuel
    omega
  | succ f ih =>
    intro suffix cur hEq hSufSorted hFuel
    unfold collectKeysetPages keysetPage
    rw [hEq]
    by_cases hMore : suffix.length > limit
    · rcases keysetAfter_last_of_take_eq_drop suffix limit hSufSorted hLim hMore with ⟨c, hLast, hDrop⟩
      have hNextEq : keysetAfter c rows = suffix.drop limit := by
        cases cur with
        | none =>
          subst hEq
          exact hDrop
        | some prev =>
          dsimp only at hEq
          have hAllPrev : ∀ r ∈ rows, keysetLt c r = true → keysetLt prev r = true := by
            intro r _ hcr
            have hcInSuf : c ∈ suffix := List.mem_of_mem_take (List.mem_of_getLast? hLast)
            rw [← hEq] at hcInSuf
            have hpc : keysetLt prev c = true := (List.mem_filter.mp hcInSuf).2
            exact keysetLt_trans hpc hcr
          have hFilterComp := filter_comp_of_imp (fun r => keysetLt c r) (fun r => keysetLt prev r) rows hAllPrev
          unfold keysetAfter at hEq hDrop ⊢
          rw [hFilterComp, hEq]
          exact hDrop
      simp only [hMore, ↓reduceIte, hLast]
      have hDropLen : (suffix.drop limit).length < f := by
        simp only [List.length_drop]
        omega
      have hRec := ih (suffix.drop limit) (some c) hNextEq (strictlySorted_drop hSufSorted limit) hDropLen
      rw [hRec]
      exact List.take_append_drop limit suffix
    · simp only [hMore, ↓reduceIte]
      have hLe : suffix.length ≤ limit := Nat.le_of_not_lt hMore
      exact List.take_of_length_le hLe

/-- Main Keyset Pagination Equivalence Theorem (#170, #175):
    For any strictly sorted table `rows` (under `ORDER BY updated_at DESC, id ASC`, including
    shared `updated_at` timestamps and empty tables) and any positive page `limit`, concatenating
    all keyset-paginated slices equals `rows` identically (zero duplicates, zero omissions). -/
theorem keyset_pagination_complete_and_unique (rows : List KeysetRow) (limit : Nat)
    (hSorted : isStrictlySorted rows) (hLim : 0 < limit) :
    collectKeysetPages rows limit (rows.length + 1) none = rows :=
  collectKeysetPages_suffix rows limit hLim (rows.length + 1) rows none rfl hSorted (Nat.lt_succ_self _)

/-- Red-Team Mutant Proof (#175): dropping the `id` tie-break (`updated_at < cur.updated_at` only)
    loses rows sharing `updated_at` across a page boundary. -/
theorem keyset_missing_id_tiebreak_drops_rows :
    let r1 : KeysetRow := { updatedAt := 100, id := "s1" }
    let r2 : KeysetRow := { updatedAt := 100, id := "s2" }
    let rows : List KeysetRow := [r1, r2]
    let brokenAfter := rows.filter (fun r => decide (r.updatedAt < r1.updatedAt))
    brokenAfter = [] ∧ keysetAfter r1 rows = [r2] := by
  decide

-- #248. Each submitted node names a previously justified predecessor.
-- The input graph may contain cycles; the derivation must be acyclic.
namespace Derivation

abbrev Edges := List (Nat × Nat)

inductive Reach (edges : Edges) (root : Nat) : Nat → Prop where
  | seed : Reach edges root root
  | step {a b} : Reach edges root a → (a,b) ∈ edges → Reach edges root b

def verify (edges : Edges) (seen : List Nat) : Edges → Bool
  | [] => edges.all fun e => !seen.contains e.1 || seen.contains e.2
  | (a,b) :: more =>
    seen.contains a && edges.contains (a,b) && !seen.contains b && verify edges (b :: seen) more

theorem exact_closure (edges : Edges) (root : Nat) (proof : Edges)
    (h : verify edges [root] proof = true) (x : Nat) :
    x ∈ root :: proof.map Prod.snd ↔ Reach edges root x := by
  have aux (ps : Edges) (seen : List Nat) (valid : verify edges seen ps = true)
      (ok : ∀ n ∈ seen, Reach edges root n) (seed : root ∈ seen) :
      ∀ n, n ∈ seen ++ ps.map Prod.snd ↔ Reach edges root n := by
    induction ps generalizing seen with
    | nil =>
      simp only [verify, List.all_eq_true, Bool.or_eq_true, Bool.not_eq_true',
        List.contains_eq_mem, decide_eq_true_eq, decide_eq_false_iff_not] at valid
      simp only [List.map_nil, List.append_nil]
      intro n
      refine ⟨ok n, ?_⟩
      intro hr
      induction hr with
      | seed =>
        exact seed
      | step prev edge ih => exact (valid _ edge).resolve_left (by simpa using ih)
    | cons pair tail ih =>
      obtain ⟨a,b⟩ := pair
      simp only [verify, Bool.and_eq_true, List.contains_eq_mem, decide_eq_true_eq] at valid
      obtain ⟨⟨⟨ha, hab⟩, _⟩, next⟩ := valid
      have hb : Reach edges root b := .step (ok a ha) hab
      have rest := ih (b :: seen) next (by
        intro v hv
        rcases List.mem_cons.mp hv with rfl | hv
        · exact hb
        · exact ok _ hv) (by simp [seed])
      intro v
      simpa [or_left_comm, or_comm, or_assoc] using rest v
  simpa using aux proof [root] h (by simp [Reach.seed]) (by simp) x

end Derivation

end LeanRein.RelationalSqlSpec
