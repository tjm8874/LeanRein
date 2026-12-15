namespace LeanRein.WebPilot

def login (valid active : Bool) : Bool := valid && active
def paidAfter (paid signed fresh purchase : Bool) : Bool :=
  if signed && fresh then purchase else paid
def access (authenticated owner editor paid write : Bool) : Bool :=
  authenticated && owner && (!write || (editor && paid))

theorem login_active (v a : Bool) : login v a = true → a = true := by
  simp [login]
theorem replay (p s b : Bool) : paidAfter p s false b = p := by
  simp [paidAfter]
theorem owned_write (a o e p : Bool) :
    access a o e p true = true → o = true ∧ e = true ∧ p = true := by
  simp [access]; grind

end LeanRein.WebPilot
