/-
  LeanRein v1.19.0 — ReplayAudit (#168)
  Clean-room formalization of 3-metric replay assurance inspired by DFAH
  (Khatchadourian, arXiv:2601.15322):
    1. Decision Reproducibility (mutually exclusive named terminal classes)
    2. Trajectory Match (tool set vs. ordered sequence agreement)
    3. Evidence-Conditioned Faithfulness (grounded in tool outputs, never reasoning)
  Strictly gated by deterministic config-fingerprint equality.
-/

namespace LeanRein.ReplayAudit

/-! ## 1. Config-Fingerprint Comparison Gate -/

/-- Two replay runs are eligible for pairwise comparison strictly when both carry
    a non-empty canonical configuration fingerprint and those fingerprints match. -/
def canCompareReplayRuns (fpA fpB : String) : Bool :=
  (fpA != "") && (fpA == fpB)

/-! ## 2. Closed, Mutually Exclusive Terminal Decision Classes -/

def allReplayDecisionClasses : List String :=
  [ "approved_completed"
  , "denied_approval"
  , "denied_budget"
  , "denied_egress"
  , "denied_peer_dispatch"
  , "halted_loop"
  , "cancelled"
  , "failed_other"
  ]

/-- Deterministic total classifier mapping `(status, stopReason, denyDomain)` into
    one of the 8 mutually exclusive named terminal decision classes. -/
def classifyReplayDecision (status stopReason denyDomain : String) : String :=
  if status == "cancelled" then
    "cancelled"
  else if stopReason == "loop_detected" || stopReason == "max_turns" || stopReason == "max_tool_calls" then
    "halted_loop"
  else if denyDomain == "approval" || stopReason == "waiting_approval" then
    "denied_approval"
  else if denyDomain == "budget" || stopReason == "budget_exhausted" then
    "denied_budget"
  else if denyDomain == "egress" then
    "denied_egress"
  else if denyDomain == "peer_dispatch" then
    "denied_peer_dispatch"
  else if status == "completed" then
    "approved_completed"
  else
    "failed_other"

/-! ## 3. Formal Replay Audit Theorems (0 sorry) -/

theorem replay_compare_requires_fingerprint_match (fpA fpB : String)
    (h : canCompareReplayRuns fpA fpB = true) :
    fpA ≠ "" ∧ fpA = fpB := by
  unfold canCompareReplayRuns at h
  simp only [Bool.and_eq_true, bne_iff_ne, beq_iff_eq] at h
  exact h

theorem replay_compare_reflexive_nonempty (fp : String) (h : fp ≠ "") :
    canCompareReplayRuns fp fp = true := by
  unfold canCompareReplayRuns
  simp [h]

theorem replay_compare_symmetric (fpA fpB : String) :
    canCompareReplayRuns fpA fpB = canCompareReplayRuns fpB fpA := by
  unfold canCompareReplayRuns
  by_cases hEq : fpA = fpB
  · subst hEq; rfl
  · have h1 : (fpA == fpB) = false := beq_false_of_ne hEq
    have h2 : (fpB == fpA) = false := beq_false_of_ne (Ne.symm hEq)
    simp [h1, h2]

theorem replay_decision_class_exclusive :
    (allReplayDecisionClasses.eraseDups).length = allReplayDecisionClasses.length ∧
    allReplayDecisionClasses.length = 8 := by
  decide

theorem replay_decision_class_closed (status stopReason denyDomain : String) :
    (classifyReplayDecision status stopReason denyDomain) ∈ allReplayDecisionClasses := by
  unfold classifyReplayDecision allReplayDecisionClasses
  split
  · simp
  · split
    · simp
    · split
      · simp
      · split
        · simp
        · split
          · simp
          · split
            · simp
            · split <;> simp

/-- Minimal transcript record used to prove the 3 DFAH metrics are mutually independent. -/
structure MiniTranscript where
  decision     : String
  tools        : List String
  toolEvidence : List String
  reasoning    : List String
  finalClaims  : List String
  deriving DecidableEq, Repr

def decisionAgree (a b : MiniTranscript) : Bool :=
  a.decision == b.decision

def trajectorySeqAgree (a b : MiniTranscript) : Bool :=
  a.tools == b.tools

/-- Evidence-conditioned faithfulness: every final claim must appear in `toolEvidence`
    (never satisfied by `reasoning` alone). -/
def evidenceFaithful (t : MiniTranscript) : Bool :=
  t.finalClaims.all (fun c => t.toolEvidence.contains c)

/-- Constructive witness theorem proving DFAH metric separation:
    (1) same decision does not imply same tool trajectory,
    (2) same decision + same trajectory does not imply evidence faithfulness (reasoning != evidence),
    (3) same trajectory does not imply same decision. -/
theorem replay_metrics_independent :
    let base : MiniTranscript :=
      { decision := "approved_completed", tools := ["read", "check"], toolEvidence := ["fact:ok"], reasoning := [], finalClaims := ["fact:ok"] }
    let reordered : MiniTranscript :=
      { base with tools := ["check", "read"] }
    let reasoningOnly : MiniTranscript :=
      { base with toolEvidence := [], reasoning := ["fact:ok"], finalClaims := ["fact:ok"] }
    let diffDecision : MiniTranscript :=
      { base with decision := "denied_egress" }
    (decisionAgree base reordered = true ∧ trajectorySeqAgree base reordered = false) ∧
    (decisionAgree base reasoningOnly = true ∧ trajectorySeqAgree base reasoningOnly = true ∧ evidenceFaithful reasoningOnly = false ∧ evidenceFaithful base = true) ∧
    (trajectorySeqAgree base diffDecision = true ∧ decisionAgree base diffDecision = false) := by
  decide

end LeanRein.ReplayAudit
