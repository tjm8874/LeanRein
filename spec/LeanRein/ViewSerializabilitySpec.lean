namespace LeanRein.ViewSerializabilitySpec

-- Two transactions each read and then write one row. Version zero is the
-- initial writer. The reads-from edges and final writer determine the view.
structure View where
  readA : Nat
  readB : Nat
  last : Nat
  deriving DecidableEq

def serial (aFirst : Bool) : View :=
  if aFirst then ⟨0,1,2⟩ else ⟨2,0,1⟩

def isViewSerializable (v : View) : Bool :=
  [true, false].any fun order => v == serial order

theorem exact_view (v : View) :
    isViewSerializable v = true ↔ ∃ order, v = serial order := by
  simp [isViewSerializable, Bool.exists_bool, or_comm]

theorem split_read (last : Nat) : isViewSerializable ⟨0,0,last⟩ = false := by
  simp [isViewSerializable, serial, beq_iff_eq]

def vectors := [0,2].flatMap fun a =>
  [0,1].flatMap fun b =>
    [1,2].map fun last => s!"{a}|{b}|{last}|{isViewSerializable ⟨a,b,last⟩}"

end LeanRein.ViewSerializabilitySpec
