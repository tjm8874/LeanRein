import Std

namespace LeanRein.Isolation

-- A cycle in a finite graph has a nonempty core with an internal
-- predecessor for every vertex. This definition includes self loops.
abbrev Edge := Nat → Nat → Bool

def Cycle (e : Edge) (nodes : List Nat) : Prop :=
  ∃ s : List Nat, s ≠ [] ∧ s ⊆ nodes ∧ ∀ v ∈ s, ∃ u ∈ s, e u v = true

-- Equal ranks are independent and may be ordered by transaction ID.
def Serial (e : Edge) (nodes : List Nat) (n : Nat) : Prop :=
  ∃ rank : Nat → Nat, ∀ v ∈ nodes,
    rank v < n ∧ ∀ u ∈ nodes, e u v = true → rank u < rank v

def rest (e : Edge) (xs : List Nat) := xs.filter fun v => xs.any (fun u => e u v)

def peel (e : Edge) : Nat → List Nat → Bool
  | 0, xs => xs.isEmpty
  | n+1, xs => peel e n (rest e xs)

private theorem mem_rest (e : Edge) (xs : List Nat) (v : Nat) :
    v ∈ rest e xs ↔ v ∈ xs ∧ ∃ u ∈ xs, e u v = true := by
  simp [rest, List.any_eq_true]

private theorem peel_order (e : Edge) (n : Nat) (xs : List Nat) :
    peel e n xs = true ↔ Serial e xs n := by
  induction n generalizing xs with
  | zero =>
    cases xs with
    | nil => exact ⟨fun _ => ⟨id, by simp⟩, fun _ => rfl⟩
    | cons a l =>
      constructor
      · intro h; contradiction
      · rintro ⟨r, h⟩
        exact False.elim (Nat.not_lt_zero _ (h a (by simp)).1)
  | succ n ih =>
    rw [peel, ih]
    constructor
    · rintro ⟨r, h⟩
      refine ⟨fun x => if x ∈ rest e xs then r x + 1 else 0, ?_⟩
      intro v hv
      dsimp only
      constructor
      · split
        · next h' => exact Nat.succ_lt_succ (h v h').1
        · omega
      · intro u hu edge
        have hv' := (mem_rest e xs v).mpr ⟨hv,u,hu,edge⟩
        rw [ite_eq_left hv']
        split
        · next hu' => exact Nat.succ_lt_succ ((h v hv').2 u hu' edge)
        · omega
    · rintro ⟨r, h⟩
      refine ⟨fun v => r v - 1, ?_⟩
      intro v hv
      obtain ⟨hv', w, hw, he⟩ := (mem_rest e xs v).mp hv
      dsimp only
      have upper := (h v hv').1
      have lower := (h v hv').2 w hw he
      constructor
      · omega
      · intro u hu edge
        obtain ⟨hu', a, ha, ea⟩ := (mem_rest e xs u).mp hu
        have := (h u hu').2 a ha ea
        have := (h v hv').2 u hu' edge
        omega

private theorem peel_cycle (e : Edge) (n : Nat) (xs : List Nat) (bound : xs.length ≤ n) :
    peel e n xs = true ↔ ¬Cycle e xs := by
  induction n generalizing xs with
  | zero =>
    have : xs = [] := by simpa using bound
    subst xs
    simp [peel, Cycle] <;> grind
  | succ n ih =>
    rw [peel]
    by_cases h : rest e xs = xs
    · by_cases empty : xs = []
      · rw [h, ih xs (by simp [empty])]
      · have cyc : Cycle e xs := ⟨xs, empty, fun _ h' => h', fun v hv =>
          ((mem_rest e xs v).mp (by rwa [h])).2⟩
        have stuck : ∀ k, peel e k xs = false := by
          intro k
          induction k with
          | zero => simp [peel, empty]
          | succ k hk => rw [peel, h, hk]
        simp [h, stuck, cyc]
    · have less : (rest e xs).length < xs.length := by
        apply List.length_filter_lt_length_iff_exists.mpr
        apply Classical.byContradiction; intro hn
        exact h (List.filter_eq_self.mpr (fun a ha => by
          apply Classical.byContradiction; intro hx
          exact hn ⟨a,ha,hx⟩))
      rw [ih _ (by omega)]
      apply not_congr
      constructor
      · rintro ⟨s, ne, sub, pred⟩
        exact ⟨s, ne, fun v hv => ((mem_rest e xs v).mp (sub hv)).1, pred⟩
      · rintro ⟨s, ne, sub, pred⟩
        refine ⟨s, ne, ?_, pred⟩
        intro v hv
        obtain ⟨u,hu,edge⟩ := pred v hv
        exact (mem_rest e xs v).mpr ⟨sub hv,u,sub hu,edge⟩

theorem strict_order (e : Edge) (xs : List Nat) :
    ¬Cycle e xs ↔ Serial e xs xs.length :=
  (peel_cycle e xs.length xs (Nat.le_refl _)).symm.trans (peel_order e xs.length xs)

theorem checker_exact (e : Edge) (xs : List Nat) :
    peel e xs.length xs = true ↔ Serial e xs xs.length := peel_order e xs.length xs

inductive TxOp where
  | readKey (key : Nat) (versions : List Nat)
  | writeKey (key version : Nat)
  | retryBusy (attempts : Nat)
  | commit | abort

structure Tx where
  startTs : Nat
  commitTs : Nat
  ops : List TxOp

structure Point where
  startTs : Nat
  commitTs : Nat
  rk : Nat
  rv : Nat
  wk : Nat
  wv : Nat
  deriving Inhabited

inductive EdgeKind where
  | ww | wr | rw | realTime | choice (versions : List Nat)

-- All version numbers start at zero. The observed reads choose dependencies
-- together, so the same read cannot choose different versions for WR and RW.
def EdgeKind.expand (t : Tx) (k w v : Nat) : EdgeKind → List (Option Point)
  | .choice options => options.map fun x => some ⟨t.startTs,t.commitTs,k,x,w,v⟩
  | _ => []

def alternatives (t : Tx) : List (Option Point) :=
  if t.startTs ≥ t.commitTs then [] else
  match t.ops with
  | [.retryBusy _, .abort] => [none]
  | [.retryBusy _, .readKey k vs, .writeKey w v, .commit] =>
    (EdgeKind.choice vs).expand t k w v
  | _ => []

def conflict (a b : Point) : EdgeKind → Bool
  | .realTime => a.commitTs < b.startTs
  | .ww => a.wk == b.wk && a.wv ≤ b.wv
  | .wr => a.wk == b.rk && a.wv ≤ b.rv
  | .rw => a.rk == b.wk && a.rv < b.wv
  | .choice _ => false

def edges (xs : List Point) (i j : Nat) : Bool :=
  i != j && [EdgeKind.realTime, .ww, .wr, .rw].any (conflict xs[i]! xs[j]!)

def ordered (xs : List Point) : Bool :=
  peel (edges xs) xs.length (List.range xs.length)

def observed (xs : List Point) (key version : Nat) : Bool :=
  version == 0 || xs.any (fun x => x.wk == key && x.wv == version)

def consistent (xs : List Point) : Bool :=
  ordered xs && xs.all fun x =>
    x.wv > 0 && observed xs x.rk x.rv && observed xs x.wk (x.wv - 1) &&
    (x.rk != x.wk || x.wv == x.rv + 1)

def resolve (check : List Point → Bool) : List Tx → List Point → Bool
  | [], xs => check xs
  | t :: ts, xs => (alternatives t).any fun p =>
    resolve check ts (match p with | none => xs | some x => x :: xs)

def decodeHistory (rows : List (List Nat)) : Option String := do
  if rows.isEmpty || rows.length > 32 then return "invalid"
  let mut choices := 1
  let mut txs := []
  for row in rows do
    match row with
    | [a,b,retries] =>
      if a ≥ b then return "invalid"
      txs := (⟨a,b,[TxOp.retryBusy retries, .abort]⟩ : Tx) :: txs
    | a :: b :: retries :: wk :: wv :: rk :: versions =>
      choices := choices * versions.length
      if a ≥ b || versions.isEmpty || choices > 128 then return "invalid"
      txs := ⟨a,b,[.retryBusy retries,.readKey rk versions,.writeKey wk wv,.commit]⟩ :: txs
    | _ => return "invalid"
  if resolve consistent txs [] then return "serial"
  if resolve ordered txs [] then return "invalid"
  return "cycle"

theorem lost_update : ordered [⟨1,3,1,0,1,1⟩, ⟨2,4,1,0,1,1⟩] = false := by decide
theorem write_skew : ordered [⟨1,3,1,0,2,1⟩, ⟨2,4,2,0,1,1⟩] = false := by decide

-- #245. Committed point histories with unique event times. startTs denotes
-- snapshot acquisition, not BEGIN. Version 0 is initial; wv=0 means read-only.
def visible (xs : List Point) (key time : Nat) : Nat :=
  xs.foldl (fun v x => if x.wk == key && x.commitTs < time then max v x.wv else v) 0

def snapshotIsolation (xs : List Point) : Bool :=
  xs.all fun x =>
    x.rv == visible xs x.rk x.startTs &&
    (x.wv == 0 || (x.wv == visible xs x.wk x.startTs + 1 &&
      !xs.any fun y => y.wv != 0 && y.wk == x.wk &&
        x.startTs < y.commitTs && y.commitTs < x.commitTs))

def serialEdges (xs : List Point) (i j : Nat) : Bool :=
  let a := xs[i]!
  let b := xs[j]!
  i != j && (conflict a b .realTime ||
    (a.wv != 0 && b.wv != 0 && conflict a b .ww) ||
    (a.wv != 0 && conflict a b .wr) || (b.wv != 0 && conflict a b .rw))

def serialSnapshot (xs : List Point) : Bool :=
  snapshotIsolation xs && peel (serialEdges xs) xs.length (List.range xs.length)

theorem serial_snapshot_order (xs : List Point) :
    serialSnapshot xs = true ↔ snapshotIsolation xs = true ∧
      Serial (serialEdges xs) (List.range xs.length) xs.length := by
  simp [serialSnapshot, peel_order]

theorem snapshot_skew :
    let xs := [Point.mk 1 3 1 0 2 1, Point.mk 2 4 2 0 1 1]
    snapshotIsolation xs = true ∧ serialSnapshot xs = false := by decide

def decodeLevels (rows : List (List Nat)) : Option String := do
  if rows.isEmpty || rows.length > 32 then return "invalid"
  let mut seen := []
  let mut xs := []
  for row in rows do
    let [a,b,rk,rv,wk,wv] := row | return "invalid"
    if a ≥ b || seen.contains a || seen.contains b then return "invalid"
    seen := a :: b :: seen
    xs := Point.mk a b rk rv wk wv :: xs
  if serialSnapshot xs then return "strict"
  if snapshotIsolation xs then return "snapshot_only"
  return "invalid"

end LeanRein.Isolation
