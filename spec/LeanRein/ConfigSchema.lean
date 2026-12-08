/-
  LeanRein v0.9.5 — ConfigSchema
  SSOT for the 22 Self-Documented JSON 4-field configuration leaves
  and Owner Ceiling monotonic lattice proofs.
-/

namespace LeanRein.ConfigSchema

inductive InferenceEgress where
  | loopbackOnly
  | trustedLanOnly
  | cloudAllowed
  deriving DecidableEq, Repr

def InferenceEgress.rank : InferenceEgress → Nat
  | .loopbackOnly   => 0
  | .trustedLanOnly => 1
  | .cloudAllowed   => 2

def InferenceEgress.min (a b : InferenceEgress) : InferenceEgress :=
  if a.rank ≤ b.rank then a else b

inductive ChannelEgress where
  | none
  | allowlisted
  | standard
  deriving DecidableEq, Repr

def ChannelEgress.rank : ChannelEgress → Nat
  | .none        => 0
  | .allowlisted => 1
  | .standard    => 2

def ChannelEgress.min (a b : ChannelEgress) : ChannelEgress :=
  if a.rank ≤ b.rank then a else b

structure EffectiveSecurity where
  inferenceEgress : InferenceEgress
  channelEgress   : ChannelEgress
  dailyBudgetUsd  : Nat
  deriving DecidableEq, Repr

def resolveEffective (ceiling requested : EffectiveSecurity) : EffectiveSecurity :=
  { inferenceEgress := InferenceEgress.min ceiling.inferenceEgress requested.inferenceEgress
  , channelEgress   := ChannelEgress.min ceiling.channelEgress requested.channelEgress
  , dailyBudgetUsd  := Nat.min ceiling.dailyBudgetUsd requested.dailyBudgetUsd }

theorem inference_ceiling_monotone (c r : InferenceEgress) :
    (InferenceEgress.min c r).rank ≤ c.rank := by
  unfold InferenceEgress.min
  split
  · exact Nat.le_refl _
  · rename_i h
    exact Nat.le_of_lt (Nat.lt_of_not_le h)

theorem channel_ceiling_monotone (c r : ChannelEgress) :
    (ChannelEgress.min c r).rank ≤ c.rank := by
  unfold ChannelEgress.min
  split
  · exact Nat.le_refl _
  · rename_i h
    exact Nat.le_of_lt (Nat.lt_of_not_le h)

theorem ceiling_monotone (ceiling requested : EffectiveSecurity) :
    (resolveEffective ceiling requested).inferenceEgress.rank ≤ ceiling.inferenceEgress.rank ∧
    (resolveEffective ceiling requested).channelEgress.rank ≤ ceiling.channelEgress.rank ∧
    (resolveEffective ceiling requested).dailyBudgetUsd ≤ ceiling.dailyBudgetUsd := by
  refine ⟨inference_ceiling_monotone _ _, channel_ceiling_monotone _ _, ?_⟩
  exact Nat.min_le_left _ _

theorem inference_min_idem (c r : InferenceEgress) :
    InferenceEgress.min c (InferenceEgress.min c r) = InferenceEgress.min c r := by
  cases c <;> cases r <;> rfl

theorem channel_min_idem (c r : ChannelEgress) :
    ChannelEgress.min c (ChannelEgress.min c r) = ChannelEgress.min c r := by
  cases c <;> cases r <;> rfl

theorem ceiling_idempotent (ceiling requested : EffectiveSecurity) :
    resolveEffective ceiling (resolveEffective ceiling requested) =
    resolveEffective ceiling requested := by
  cases ceiling with
  | mk ci cc cb =>
    cases requested with
    | mk ri rc rb =>
      unfold resolveEffective
      dsimp
      rw [inference_min_idem, channel_min_idem]
      congr 1
      exact Nat.min_eq_right (Nat.min_le_left cb rb)

inductive JsonVal where
  | str : String → JsonVal
  | nat : Nat → JsonVal
  deriving DecidableEq, Repr

structure ConfigLeaf where
  sectionName : String
  key         : String
  description : String
  range       : String
  defaultVal  : JsonVal
  settingVal  : JsonVal
  deriving DecidableEq, Repr

def canonicalLeaves : List ConfigLeaf :=
  [ { sectionName := "server", key := "deployment_mode"
      description := "Runtime environment topology (local_host for physical PC/Mac/VPS, cf_computer for Phase 5 Cloudflare VM)"
      range := "\"local_host\" | \"cf_computer\""
      defaultVal := .str "local_host", settingVal := .str "local_host" }
  , { sectionName := "server", key := "bind_addr"
      description := "Public API HTTP/SSE listen address"
      range := "valid host:port string"
      defaultVal := .str "127.0.0.1:8420", settingVal := .str "127.0.0.1:8420" }
  , { sectionName := "server", key := "internal_admin_addr"
      description := "Loopback/DO-only internal address for scheduler ticks and lifecycle hooks"
      range := "loopback host:port | unix socket path"
      defaultVal := .str "127.0.0.1:8421", settingVal := .str "127.0.0.1:8421" }
  , { sectionName := "server", key := "allowed_origins"
      description := "Comma-separated allowed browser Origin headers for Cookie-authenticated Web/PWA requests"
      range := "non-empty origin list | \"same-origin\""
      defaultVal := .str "same-origin", settingVal := .str "same-origin" }
  , { sectionName := "server", key := "trusted_lan_cidrs"
      description := "Comma-separated CIDRs for trusted home LAN, Tailscale (100.64.0.0/10), and ZeroTier mesh subnets"
      range := "comma-separated IPv4/IPv6 CIDRs | \"\""
      defaultVal := .str "", settingVal := .str "192.168.10.0/24,100.64.0.0/10,10.147.0.0/16" }
  , { sectionName := "security", key := "max_inference_egress"
      description := "Owner ceiling for LLM/STT/TTS/VLM inference payloads"
      range := "\"loopback_only\" | \"trusted_lan_only\" | \"cloud_allowed\""
      defaultVal := .str "cloud_allowed", settingVal := .str "cloud_allowed" }
  , { sectionName := "security", key := "max_channel_connector_egress"
      description := "Owner ceiling for external bot replies, webhooks, and connectors"
      range := "\"none\" | \"allowlisted\" | \"standard\""
      defaultVal := .str "standard", settingVal := .str "standard" }
  , { sectionName := "security", key := "daily_cloud_budget_micro_usd"
      description := "Owner-enforced daily spending cap in micro-USD (10% reserved for interactive turns)"
      range := "0 to 1000000000"
      defaultVal := .nat 5000000, settingVal := .nat 5000000 }
  , { sectionName := "egress_proxy", key := "allowed_domains"
      description := "Hostnames (leading-dot suffix match) reachable by sandboxed subprocesses via core Egress Proxy"
      range := "comma-separated hostnames | \"\""
      defaultVal := .str "", settingVal := .str ".github.com,.githubusercontent.com,proxy.golang.org,registry.npmjs.org" }
  , { sectionName := "egress_proxy", key := "unknown_domain_action"
      description := "Action when a sandboxed subprocess requests a domain not in allowed_domains"
      range := "\"deny\" | \"ask_owner\""
      defaultVal := .str "deny", settingVal := .str "deny" }
  , { sectionName := "routing", key := "probe_dial_timeout_ms"
      description := "Fast mesh/LAN endpoint reachability probe timeout in milliseconds"
      range := "50 to 5000"
      defaultVal := .nat 200, settingVal := .nat 200 }
  , { sectionName := "routing", key := "prefill_ttft_timeout_ms"
      description := "Maximum time-to-first-token deadline in milliseconds for large local prefill"
      range := "1000 to 600000"
      defaultVal := .nat 60000, settingVal := .nat 60000 }
  , { sectionName := "routing", key := "min_decision_conf_bps"
      description := "Minimum Tier 0 classification confidence (basis points) before routing to high-reasoning endpoint"
      range := "0 to 10000"
      defaultVal := .nat 7500, settingVal := .nat 7500 }
  , { sectionName := "routing", key := "min_output_quality_bps"
      description := "Minimum rubric quality score (basis points) required before 1-shot escalation"
      range := "0 to 10000"
      defaultVal := .nat 7000, settingVal := .nat 7000 }
  , { sectionName := "routing", key := "reserved_interactive_slots"
      description := "Local GPU slots reserved for interactive turns (time-sliced yield when total_slots == 1)"
      range := "0 to 16"
      defaultVal := .nat 1, settingVal := .nat 1 }
  , { sectionName := "collab_and_factory", key := "max_collab_hops"
      description := "Maximum AI-to-AI delegation stages per collab_chain before transitioning to waiting_human_checkpoint"
      range := "1 to 10"
      defaultVal := .nat 3, settingVal := .nat 3 }
  , { sectionName := "collab_and_factory", key := "default_chain_budget_micro_usd"
      description := "Default spending ceiling in micro-USD (settled + reserved) for a single multi-AI collab_chain"
      range := "0 to 100000000"
      defaultVal := .nat 1000000, settingVal := .nat 1000000 }
  , { sectionName := "collab_and_factory", key := "max_auto_issues_per_day"
      description := "Maximum automated Clean-Room Scout issues allowed to be filed per project per UTC day"
      range := "0 to 50"
      defaultVal := .nat 3, settingVal := .nat 3 }
  , { sectionName := "collab_and_factory", key := "heartbeat_interval_sec"
      description := "Active Run liveness heartbeat interval in seconds (>3x triggers stale warning on /api/v1/status)"
      range := "10 to 300"
      defaultVal := .nat 60, settingVal := .nat 60 }
  , { sectionName := "collab_and_factory", key := "loop_window_size"
      description := "Sliding history window of recent tool calls hashed by SHA-256 for ping-pong cycle detection"
      range := "3 to 50"
      defaultVal := .nat 10, settingVal := .nat 10 }
  , { sectionName := "collab_and_factory", key := "loop_repeat_threshold"
      description := "Identical (tool_name, canonical_args_hash) occurrences within loop_window_size before loop warning/halt"
      range := "2 to 20"
      defaultVal := .nat 5, settingVal := .nat 5 }
  , { sectionName := "collab_and_factory", key := "stall_window_steps"
      description := "Consecutive steps without new verify_cmd pass, unseen worktree tree_sha, or new Artifact before stall warning/halt"
      range := "3 to 30"
      defaultVal := .nat 8, settingVal := .nat 8 }
  ]

theorem canonical_leaf_count : canonicalLeaves.length = 22 := rfl

end LeanRein.ConfigSchema
