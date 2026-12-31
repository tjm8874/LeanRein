import LeanRein.RelationalSqlSpec

namespace LeanRein.HoldLifecycleSpec

open LeanRein.SSOTIr
open LeanRein.RelationalSqlSpec

-- An expired dispatch is ambiguous, not a refund. Its persistent ledger
-- state is settledUncancelableUnknown. Equality is still inside the lease.
structure Hold where
  row : UsageRow
  deadline : Nat
  deriving Repr

def capture (h : Hold) (paid : Nat) : Hold :=
  if h.row.state == .reserved && paid ≤ h.row.reservedMicro then
    { h with row := { h.row with state := .settled, settledMicro := paid } }
  else h

def recover (h : Hold) (now : Nat) : Hold :=
  if h.row.state == .reserved && h.deadline < now then
    { h with row := { h.row with state := .settledUncancelableUnknown,
                                 settledMicro := h.row.reservedMicro } }
  else h

theorem terminal_hold_irreversible (h : Hold) (n : Nat) (ht : h.row.state ≠ .reserved) :
    capture h n = h ∧ recover h n = h := by
  simp [capture, recover, ht]

theorem no_over_capture (h : Hold) (paid : Nat) (hw : usageRowWellFormed h.row) :
    (capture h paid).row.settledMicro ≤ h.row.reservedMicro := by
  unfold capture
  split
  · simp_all
  · cases hs : h.row.state <;> simp [usageRowWellFormed, hs] at hw <;> omega

theorem idempotent_retry_preserves_state (h : Hold) (n : Nat) :
    recover (recover h n) n = recover h n ∧ capture (capture h n) n = capture h n := by
  constructor
  · unfold recover
    split <;> simp_all
  · unfold capture
    split <;> simp_all

-- A confirmation reports usage, whereas capture takes an already-authorized amount.
def confirm (h : Hold) (now reported : Nat) : Bool × Hold :=
  if h.row.state == .reserved && now ≤ h.deadline then
    (true, capture h (min reported h.row.reservedMicro))
  else (false, h)

theorem expired_confirmation (h : Hold) (now reported : Nat) (late : h.deadline < now) :
    confirm h now reported = (false, h) := by
  simp [confirm, Nat.not_le_of_gt late]

theorem timely_confirmation (h : Hold) (now reported : Nat)
    (active : h.row.state = .reserved) (timely : now ≤ h.deadline) :
    (confirm h now reported).1 = true ∧
    (confirm h now reported).2.row.state = .settled ∧
    (confirm h now reported).2.row.settledMicro = min reported h.row.reservedMicro := by
  simp [confirm, capture, active, timely, Nat.min_le_right]

def confirmVectors := [1,2,3,4].flatMap fun cap =>
  (List.range (cap+3)).flatMap fun reported =>
    [119,120,121].map fun now =>
      let h : Hold := ⟨⟨"r",.reserved,cap,0⟩,120⟩
      let (ok, next) := confirm h now reported
      let last := recover next now
      s!"{cap}|{reported}|{now}|{ok}|{stateName next.row.state}|{next.row.settledMicro}|{stateName last.row.state}|{last.row.settledMicro}"

def updateVectors := ["reserved", "settled_uncancelable_unknown", "upsert"].flatMap fun mode =>
  (List.range 4).map fun amount =>
    let pending := mode == "reserved"
    let old := if pending then "reserved" else "settled_uncancelable_unknown"
    let ok := validAmountUpdate old 2 (if pending then 0 else 2) "settled_uncancelable_unknown" amount amount
    s!"{mode}|{amount}|{ok}"

def leaseVectors := [99,100,101].map fun now =>
  let h : Hold := ⟨⟨"r",.reserved,7,0⟩,100⟩
  let result := (recover h now).row
  s!"{now}|{stateName result.state}|{result.settledMicro}"

end LeanRein.HoldLifecycleSpec
