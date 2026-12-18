namespace LeanRein.McpBoundary

def maxTokens : Nat := 32768
def maxBytes : Nat := 65536
def maxDepth : Nat := 8
def maxName : Nat := 128
def defaultTokens : Nat := 512
def alphabet := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-."
def extraSlot := ":+"
def extraPrincipal := ":"

def validName (s extra : String) : Bool :=
  s != "" && s.length ≤ maxName && s != "." && !(s.toList.zip s.toList.tail).any (fun p => p == ('.', '.')) &&
    s.toList.all (fun c => (alphabet ++ extra).toList.contains c)

def access {α} (both : α → α → α) (principalOK sameCaller sameProject active : α) : α :=
  both principalOK (both sameCaller (both sameProject active))

def collect (caller authenticated project billing : String) (active : Bool) : Bool :=
  access (· && ·) (validName caller extraPrincipal) (caller == authenticated)
    (project == billing) active

def consult (peer model runId : String) (tokens : Int) : Bool :=
  access (· && ·) (validName peer "") (model.isEmpty || validName model "")
    (runId.isEmpty || validName runId "") (decide (1 ≤ tokens ∧ tokens ≤ maxTokens))

def schedule (automation slot : String) (depth bytes : Nat) (encoded : Bool) : Bool :=
  access (· && ·) (validName automation "") (validName slot extraSlot) encoded
    (decide (depth ≤ maxDepth ∧ bytes ≤ maxBytes))

theorem scope_sound (a b p q : String) (active : Bool) (h : collect a b p q active = true) :
    a ≠ "" ∧ a = b ∧ p = q ∧ active = true := by
  simp [collect, access, validName] at h
  grind

def pathLikeModel : String := "../x?y"

theorem counterexamples :
    collect "" "human:owner" "p" "p" true = false ∧
    collect "human:owner" "human:owner" "p" "q" true = false ∧
    consult "gpt" pathLikeModel "run" 1 = false ∧ consult "gpt" "" "" 0 = false ∧
    consult "gpt" "gpt-5" "run-1" 512 = true ∧
    collect "human:owner" "human:owner" "p" "p" true = true := by decide +kernel

theorem bounded (peer model runId : String) (tokens : Int)
    (h : consult peer model runId tokens = true) : 1 ≤ tokens ∧ tokens ≤ maxTokens := by
  simp [consult, access] at h
  exact h.2.2.2

end LeanRein.McpBoundary
