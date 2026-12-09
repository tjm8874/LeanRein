/-
  LeanRein v1.3.0 — GoRefinement (#53)
  Wire-string Lean model mirroring `internal/principal/risk.go` and proving:
  1. Exhaustive refinement across all 480 closed enum combinations (`by decide`)
  2. Unbounded fail-closed guarantees for ANY arbitrary unknown wire string (`String`).
-/
import LeanRein.ApprovalAcl
import LeanRein.OracleKernel

namespace LeanRein.GoRefinement

open LeanRein.ApprovalAcl
open LeanRein.OracleKernel

def scopeToWire : ActionScope → String
  | .toolCall          => "tool_call"
  | .channelForward    => "channel_forward"
  | .peerEgress        => "peer_egress"
  | .scmIssue          => "scm_issue"
  | .scmPush           => "scm_push"
  | .scmPr             => "scm_pr"
  | .scmMerge          => "scm_merge"
  | .scmRelease        => "scm_release"
  | .trustCoreOverride => "trust_core_override"
  | .memoryQuarantine  => "memory_quarantine"

def effectToWire : SideEffectClass → String
  | .read          => "read"
  | .writeLocal    => "write_local"
  | .writeExternal => "write_external"
  | .destructive   => "destructive"

def taintToWire : TaintClass → String
  | .none       => "none"
  | .repoPinned => "repo_pinned"
  | .external   => "external"

def goParseTaintClass (raw : String) : Option TaintClass :=
  match raw with
  | "none"        => some .none
  | "repo_pinned" => some .repoPinned
  | "external"    => some .external
  | _             => none

def goParseActionScope (raw : String) : Option ActionScope :=
  match raw with
  | "tool_call"           => some .toolCall
  | "channel_forward"     => some .channelForward
  | "peer_egress"         => some .peerEgress
  | "scm_issue"           => some .scmIssue
  | "scm_push"            => some .scmPush
  | "scm_pr"              => some .scmPr
  | "scm_merge"           => some .scmMerge
  | "scm_release"         => some .scmRelease
  | "trust_core_override" => some .trustCoreOverride
  | "memory_quarantine"   => some .memoryQuarantine
  | _                     => none

def goTaintRank (raw : String) : Nat :=
  match raw with
  | "none"        => 0
  | "repo_pinned" => 1
  | _             => 2

def goEscalateTaint (cur incoming : String) : String :=
  match goParseTaintClass cur, goParseTaintClass incoming with
  | some _, some _ => if goTaintRank incoming > goTaintRank cur then incoming else cur
  | _, _           => "external"

def goActionFloorBps (scope : String) : Nat :=
  match goParseActionScope scope with
  | none => 9500
  | some .scmMerge | some .scmRelease => 7500
  | some .trustCoreOverride => 9500
  | some _ => 0

def goBaseEffectBps (effect : String) : Nat :=
  match effect with
  | "read"           => 0
  | "write_local"    => 1500
  | "write_external" => 4500
  | _                => 7500

def goComputeRiskBps (scope effect taint : String) (isolatedWorktree sensitiveTarget : Bool) : Nat :=
  let base := goBaseEffectBps effect
  let crosses := !(effect == "read" || (effect == "write_local" && isolatedWorktree))
  let penalty :=
    if crosses then
      match taint with
      | "none"        => 0
      | "repo_pinned" => 1500
      | _             => 3000
    else 0
  let bonus :=
    if sensitiveTarget || scope == "trust_core_override" || scope == "scm_release" || scope == "channel_forward" then
      2500
    else 0
  let capped := Nat.min 10000 (base + penalty + bonus)
  Nat.max (goActionFloorBps scope) capped

def goCanAutoApproveViaPlaybook (enabled : Bool) (taint scope : String) : Bool :=
  if !enabled then false
  else
    match goParseTaintClass taint, goParseActionScope scope with
    | some .none, some s | some .repoPinned, some s =>
      !(s == .scmMerge || s == .scmRelease || s == .trustCoreOverride)
    | _, _ => false

theorem go_compute_risk_refines_spec :
    allScopes.all (fun s =>
      allEffects.all (fun e =>
        allTaints.all (fun t =>
          allBools.all (fun iso =>
            allBools.all (fun sec =>
              goComputeRiskBps (scopeToWire s) (effectToWire e) (taintToWire t) iso sec ==
                computeRiskBps s e t iso sec))))) = true := by
  decide

theorem go_escalate_taint_unknown_fail_closed (raw cur : String)
    (hUnk : goParseTaintClass raw = none) :
    goEscalateTaint raw cur = "external" ∧ goEscalateTaint cur raw = "external" := by
  unfold goEscalateTaint
  cases hCur : goParseTaintClass cur <;> simp [hUnk]

theorem go_auto_approve_unknown_fail_closed (enabled : Bool) (rawTaint scope : String)
    (hUnk : goParseTaintClass rawTaint = none) :
    goCanAutoApproveViaPlaybook enabled rawTaint scope = false := by
  unfold goCanAutoApproveViaPlaybook
  cases enabled <;> simp [hUnk]

end LeanRein.GoRefinement
