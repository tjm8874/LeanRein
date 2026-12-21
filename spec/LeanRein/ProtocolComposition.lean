namespace LeanRein.ProtocolComposition

/- #228. A history projection from local membership and run/slot records.
   Neither the transport nor model-supplied arguments can grant a role. -/
structure History where
  member : Bool
  writer : Bool
  ordered : Bool
  deriving DecidableEq

structure Call where
  writes : Bool
  bounded : Bool
  bound : Bool
  deriving DecidableEq

def SOPOK (h : History) (c : Call) : Prop :=
  h.member = true ∧ h.ordered = true ∧ c.bounded = true ∧ c.bound = true ∧
  (c.writes = true → h.writer = true)

def guard (h : History) (c : Call) : Bool :=
  h.member && h.ordered && c.bounded && c.bound && (!c.writes || h.writer)

theorem guard_exact (h : History) (c : Call) : guard h c = true ↔ SOPOK h c := by
  cases c with
  | mk writes bounded bound =>
    cases writes <;> simp [guard, SOPOK, and_assoc]

inductive Fact where
  | member | writer | ordered | writes | bounded | bound
  deriving DecidableEq, Repr

def layout : List Fact := [.member, .writer, .ordered, .writes, .bounded, .bound]

def decode (i : Nat) (f : Fact) : Bool := i.testBit (layout.idxOf f)

def encode (h : History) (c : Call) : Nat :=
  layout.foldl (fun acc f =>
    let bit := match f with
      | .member => h.member
      | .writer => h.writer
      | .ordered => h.ordered
      | .writes => c.writes
      | .bounded => c.bounded
      | .bound => c.bound
    acc + bit.toNat * 2 ^ layout.idxOf f) 0

def historyAt (i : Nat) : History := ⟨decode i .member, decode i .writer, decode i .ordered⟩
def callAt (i : Nat) : Call := ⟨decode i .writes, decode i .bounded, decode i .bound⟩

theorem mask_roundtrip : ∀ i : Fin 64, encode (historyAt i) (callAt i) = i.val := by
  decide +kernel

theorem facts_roundtrip (h : History) (c : Call) :
    historyAt (encode h c) = h ∧ callAt (encode h c) = c ∧ encode h c < 64 := by
  rcases h with ⟨a,b,d⟩
  rcases c with ⟨x,y,z⟩
  cases a <;> cases b <;> cases d <;> cases x <;> cases y <;> cases z <;> decide

def Fact.go : Fact → String
  | .member => "Member"
  | .writer => "Writer"
  | .ordered => "Ordered"
  | .writes => "Writes"
  | .bounded => "Bounded"
  | .bound => "Bound"

def goEncoder : String :=
  "type sopFacts struct {\n\t" ++ String.intercalate ", " (layout.map Fact.go) ++ " bool\n}\n\n" ++
  "func sopMask(f sopFacts) int {\n\tmask := 0\n" ++
  String.join (layout.map fun f => "\tif f." ++ f.go ++ " {\n\t\tmask |= " ++
    toString (2 ^ layout.idxOf f) ++ "\n\t}\n") ++ "\treturn mask\n}\n"

def atIndex (i : Nat) : Bool := guard (historyAt i) (callAt i)

def table : String := String.ofList ((List.range 64).map fun i => if atIndex i then '1' else '0')

/- #232. One project, one actor, one ordinary run, one shared key, one approval.
   The key distinguishes REST and scheduler bindings even for identical text. -/
inductive ProtocolAction where
  | collect | resume | consult | delegate | spend | schedule | create
inductive EnvironmentAction where
  | revoke | restrictEgress
inductive AdversaryAction where
  | changedParams | replayApproval | lowerTaint
inductive Action where
  | protocol (a : ProtocolAction)
  | environment (a : EnvironmentAction)
  | adversary (a : AdversaryAction)

inductive Binding where
  | free | rest | mcp
  deriving DecidableEq

structure State where
  member : Bool := true
  external : Bool := false
  cloud : Bool := true
  spent : Bool := false
  key : Binding := .free

def step (s : State) : Action → Bool × State
  | .environment .revoke => (true, {s with member := false})
  | .environment .restrictEgress => (true, {s with cloud := false})
  | .protocol .collect | .protocol .resume => (s.member, s)
  | .protocol .consult =>
    let ok := s.member && !s.external
    (ok, {s with external := s.external || ok})
  | .protocol .delegate => (!s.external, s)
  | .protocol .spend | .adversary .replayApproval =>
    let ok := s.cloud && !s.spent
    (ok, {s with spent := s.spent || ok})
  | .protocol .schedule =>
    if s.member = true ∧ s.key ≠ .rest then (true, {s with key := .mcp}) else (false, s)
  | .protocol .create =>
    if s.key ≠ .mcp then (true, {s with key := .rest}) else (false, s)
  | .adversary .changedParams => (false, s)
  | .adversary .lowerTaint => (!s.external, s)

theorem revoked_reads (s : State) (h : s.member = false) :
    (step s (.protocol .collect)).1 = false ∧ (step s (.protocol .resume)).1 = false := by
  simp [step, h]

theorem taint_blocks (s : State) (h : s.external = true) :
    (step s (.protocol .delegate)).1 = false ∧ (step s (.adversary .lowerTaint)).1 = false := by
  simp [step, h]

theorem single_use (s : State) (h : s.spent = true) :
    (step s (.adversary .replayApproval)).1 = false ∧ (step s (.protocol .spend)).1 = false := by
  simp [step, h]

theorem distinct_bindings (s : State) :
    (s.key = .rest → (step s (.protocol .schedule)).1 = false) ∧
    (s.key = .mcp → (step s (.protocol .create)).1 = false) := by
  constructor <;> intro h <;> simp [step, h]

def Preserves (s t : State) : Prop :=
  (s.member = false → t.member = false) ∧ (s.external = true → t.external = true) ∧
  (s.spent = true → t.spent = true) ∧ (s.key ≠ .free → t.key = s.key)

theorem monotone (s : State) (a : Action) : Preserves s (step s a).2 := by
  cases s with
  | mk m e c p k =>
    cases a with
    | environment a => cases a <;> simp [Preserves, step]
    | adversary a => cases a <;> simp [Preserves, step] <;> grind
    | protocol a =>
      cases a <;> cases k <;> cases m <;> simp [Preserves, step] <;> grind

def parse : String → Option Action
  | "collect" => some (.protocol .collect)
  | "resume" => some (.protocol .resume)
  | "consult" => some (.protocol .consult)
  | "delegate" => some (.protocol .delegate)
  | "spend" => some (.protocol .spend)
  | "schedule" => some (.protocol .schedule)
  | "create" => some (.protocol .create)
  | "revoke" => some (.environment .revoke)
  | "restrict" => some (.environment .restrictEgress)
  | "changed" => some (.adversary .changedParams)
  | "replay" => some (.adversary .replayApproval)
  | "lower" => some (.adversary .lowerTaint)
  | _ => none

-- Injective on the projected state. Higher bits distinguish the two key owners.
def fingerprint (s : State) : Nat :=
  s.external.toNat + 2*s.member.toNat + 4*s.cloud.toNat + 8*s.spent.toNat +
    (match s.key with | .free => 0 | .rest => 16 | .mcp => 32)

def trace (line : String) : Option String := do
  let mut state : State := {}
  let mut out := []
  for token in line.splitOn "," do
    let (ok, next) := step state (← parse token)
    state := next
    out := s!"{ok.toNat}:{fingerprint next}" :: out
  return String.intercalate "," out.reverse

end LeanRein.ProtocolComposition
