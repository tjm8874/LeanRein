# LeanRein Architecture Specification (Pure-Go Monolithic Sovereign Multi-LLM Control Plane)

> **Product**: **LeanRein** (CLI: `leanrein` / Project State Dir: `.leanrein/` / Sibling in the `LeanSonic` Formally Verified Family)  
> **Version**: **v0.9.5** (Phase 0 Initial-Verified Freeze: 23 Machine-Checked Lean 4 Theorems, Extracted `db/schema.sql`, Slimmed & 4-Doc Synchronized)  
> **Date**: 2026-12-08  
> **Documents**: [Top (`README.md`)](README.md) ｜ [トップページ (`README.ja.md`)](README.ja.md) ｜ **English Markdown (`ARCHITECTURE.en.md`)** ｜ [English HTML (`ARCHITECTURE.en.html`)](ARCHITECTURE.en.html) ｜ [日本語 Markdown (`ARCHITECTURE.md`)](ARCHITECTURE.md) ｜ [日本語 HTML (`ARCHITECTURE.html`)](ARCHITECTURE.html)  
> **Executable SSOT**: [spec/LeanRein.lean](spec/LeanRein.lean) (Lean 4.36.0 across 7 modules & 23 theorems, `0 sorry`) ｜ [db/schema.sql](db/schema.sql) (51 regular tables + 2 FTS5 virtual tables [`61` `sqlite_master` tables] & 48 triggers) ｜ [config/default.leanrein.json](config/default.leanrein.json) (22 4-field leaves emitted directly from Lean SSOT) ｜ [scripts/check_all_gates.sh](scripts/check_all_gates.sh)  
> **Target Runtime**: Pure-Go Single Static Binary (`CGO_ENABLED=0` across all 5 Tier-1 targets: `darwin/arm64`, `windows/arm64`, `windows/amd64`, `linux/arm64`, `linux/amd64` / Tier E Cloudflare Computer gated independently in Phase 5)

---

## 1. Strategic Positioning, User Pyramid & Release Gate Policy

### 1.1 Strategic Moat as a Sovereign Control Plane & Two Core Liberations

Existing local LLM and coding agent harnesses suffer from four structural problems: **① binary and dependency bloat, ② multi-language runtime complexity, ③ desktop-vs-mobile operational fragmentation, and ④ single-vendor / single-model-family lock-in**. Because inner ReAct loops, context compaction, and tool-JSON repair are rapidly commoditizing into base models and neutral standards (AAIF `Open Responses`, `MCP`, `A2A`, `ACP`), **`LeanRein`'s enduring moat is NOT a proprietary agent loop, but a single pure-Go static binary (`<= 15,000` handwritten Go LOC, `<= 30 MiB`, §8.2) that enforces a Sovereign Multi-LLM Control Plane via Lean 4 proofs and SQLite kernel invariants**:

1. **Three-Layer Containment**: OS process sandboxing, domain-verifying Egress Proxy, and a zero-credential Gate-0-protected SCM Proxy (§4.2, §11.5–11.6).
2. **Invariants Enforced by Lean 4 Theorems & SQLite Triggers**: Hard guarantees backed by 23 compiled theorems in [spec/LeanRein.lean](spec/LeanRein.lean), composite FKs and 48 triggers in [db/schema.sql](db/schema.sql), `Gates 0–5`, and step-level git tree rewind `step_snapshots` — never "prompt wishes".
3. **Cross-Family Blind Review**: Parallel, roster-frozen blind peer review across distinct model families (`collab_rounds`, §12.4) that first-party single-vendor harnesses are structurally disincentivized to provide.
4. **Sovereign Dispatch Across Local GPUs, Cloud APIs & Official ACP**: Unified routing across local GPUs (Tiers A–D), major APIs + OpenRouter, and unmodified official first-party harness invocations (`official_harness_acp`, §12.1) under a 6-tier reservation ledger and subscription quota tracker (`plan_quota_windows`).

This control plane delivers **two decisive user liberations**:
- **Liberation ① — "Carry One Edge Device; Command Every Asset Through One Sovereign Hub" (Zero-Credential Edge Device → Single Sovereign Hub)**:
  - Paired devices (`paired_devices`) store **zero vendor API keys, zero repo secrets, and zero private memory** — only their own device signing keypair. Connecting to a single `LeanRein` hub grants full command over home 100B GPUs, Git repositories, autonomous factories, multi-AI teams, and personal memory; revoking a lost device via `/api/v1/devices` immediately blocks all actions at the SQLite trigger layer with zero leaked credentials.
  - **Strict Biometric Assurance Separation**: Single-device approval of high-risk actions (`>= 7500 bps`) requires **`hardware_biometric`**, strictly reserved for devices whose W3C WebAuthn (UV-verified) assertion or hardware device-key signature over a 1-time `approval_challenges` nonce is verified directly by the `LeanRein` core (`LeanRein.ApprovalAcl.high_risk_requires_fresh_biometric_challenge`). Wearables whose fingerprint hardware is relayed through a vendor cloud without a public third-party device-key signing API (e.g., Muse Charm via vendor OAuth relay) are honestly classified as **`session_token`** (`< 7500 bps` standard operations and triage standalone; `>= 7500 bps` forwards a 1-tap WebAuthn push to the owner's FaceID/Passkey phone, counts against `channel_connector_egress`, and is blocked in `loopback_only` projects).
- **Liberation ② — "Break First-Party IDE Model Lock-In Under Full Kernel Governance" (Governed Bidirectional Multi-LLM MCP Broker)**:
  - Registering `LeanRein` as an MCP server (`leanrein mcp-serve --project <id>` or `POST /api/v1/mcp`) inside existing IDEs (such as Antigravity [Gemini/Claude-only as of 2026-12], Claude Code, or Codex) unlocks `consult_peer` and `run_cross_family_review` across Grok, GPT/Astra, OpenRouter (200+ models), and local 100B GPUs (`LeanSonic`, etc.) **while forcing every outbound call through the exact same SQLite 2-axis Egress triggers, member consent checks, `.env`/`secrets/**` workspace exclusions, 6-tier budgets, and immutable blind-review ledgers** (§12.7).

#### Release Critical Path & Externalized Catalog
- **v1 Core Critical Path (Phases 0–3)**: Focuses strictly on the Sovereign Hub, WebAuthn 1-time challenge pairing/approvals, Governed Multi-LLM MCP Broker, 3-layer containment, SQLite ledger, and lightweight PWA. Voice phrase `owner_playbooks` (DDL-guarded and disabled by default until v1.x), ultra-low-latency WebRTC tuning (Phase 4), and Tier E Cloudflare VM deployment (Phase 5 independent gate, §7.2) do not block v1 core shipment. Universal contract: **every `202 Accepted` request yields a durable `GET /api/v1/runs/{run_id}` handle without duplicate execution**.
- **Catalog & Early-Warning Indicators (R1–R7)**: Model IDs, `model_family`, pricing, source URLs, and quarterly risk indicators (R1: direct API restrictions, R2: first-party harness governance overlap, R3–R6, R7: wearable vendor-cloud signing API openness) live in Gate-0-protected `capability/catalog.json`.

### 1.2 Five-Tier User Pyramid (Tiers A–E)

| Tier | Representative Hardware / Environment (2026-12) | Persona | `LeanRein` Routing & Governance Optimization |
| :--- | :--- | :--- | :--- |
| **Tier A: Hetero / Multi-GPU Cluster** | 96–512 GB unified-memory hosts + multi-GPU local AI servers | Full-time autonomous factory power users | `trusted_lan` multi-node dispatch (single multi-GPU workstation = 1-node case); zero cloud spend required. |
| **Tier B: Single-Box Pro Engineer** | 128 GB unified-memory laptop/workstation (`darwin/arm64` / `windows/arm64`) | New standard pro developer tier | Dual-resident 100B MoE + small Decision LLM on `127.0.0.1` (`compute_domain` memory-bandwidth arbitration). |
| **Tier C: High-Speed Local Worker** | Single 12–32 GB consumer GPU + 32–64 GB RAM + NVMe SSD | Largest local-LLM demographic | Multi-thousand tps prefill / multi-hundred tps decode (`LeanSonic`); primary worker & 95%-quota evacuation target. |
| **Tier D: Roamable Hybrid Developer** | 32 GB laptop (9B Decision LLM) + Tailscale/ZeroTier + Cloud/ACP + Phone | Mobile + home + cloud hybrid | Instant local 9B triage with `200ms` dial-breaker failover between home GPU mesh and cloud APIs. |
| **Tier E: Always-On Edge "My Own Agent"** | Cloudflare Computer (Firecracker VM + DO SQLite + R2) [Phase 5] | Mobile-first / 24x7 inbox gateway | Pre-`202` DO SQLite envelope durability + `writer_epoch` side-effect fencing (§7.2 independent gate). |

### 1.3 Survey of 28 Go Precedents, Zero-SDK 3 Wire Protocols & Clean-Room Boundary

- **Terminology (`Jev` / System 1 Decider)**: **`Jev`** denotes a non-generative System 1 evaluator that takes structured state + choices/rubrics and returns typed decisions (`Choice` / `Score` / `Yes-No`) with calibrated confidence in milliseconds across local 9B logprobs or fast APIs.
- **Pure-Go Single-Binary Advantage**: Unlike TS/Bun + Tauri harnesses (~200 MB, thousands of files), a pure-Go binary ships in single-digit/low-tens of MB with tens-of-ms cold start. Across 28 surveyed Go agent repositories, **none** combined OS sandboxing + domain Egress Proxy + zero-credential SCM isolation.
- **Rejecting `fantasy` in Favor of 3 Native `net/http` Wire Protocols**: `charmbracelet/fantasy` lacks audio/image/PDF support and pulls unused AWS/Azure transitive SDKs. `LeanRein` uses **zero (`0`) external LLM SDKs**, implementing **3 native wire dialects (~1,000 LOC total)** directly over Go stdlib `net/http`: ① **`openai_compat`** (OpenAI, xAI Grok, **OpenRouter [200+ models]**, DeepSeek, all local engines, AAIF `Open Responses`), ② **`anthropic_messages`** (Claude native), and ③ **`google_genai`** (Gemini native) (§11.3).
- **Curated Pure-Go Dependencies**: ① **`modernc.org/sqlite` (v1.64+, BSD-3-Clause)** default + **`ncruces/go-sqlite3` (v0.38+, MIT; must call `sqlite3.AutoExtension(fts5.Register)` from `github.com/ncruces/go-sqlite3/ext/fts5` before opening DB; deprecated `embed` forbidden; CGO `mattn/go-sqlite3` banned)** fallback, ② official **`github.com/modelcontextprotocol/go-sdk`**, ③ `DeterminismEnv`, ④ zero-dep pure-Go WASM **`wazero` (Apache-2.0)**.
- **Strict Clean-Room Boundary**: Viewing, copying, or depending on `charmbracelet/crush` (`FSL-1.1-MIT`) or `hashicorp/go-plugin` (`MPL-2.0`) is strictly prohibited; all referenced public specs, papers, and permissive MIT/Apache-2.0 sources are logged with version and date in `CREDITS.md`.

---

## 2. Five Frozen v1 Core Contracts

### Contract 1: Point-in-Time Session Fork, Composite-FK Project Isolation & Voice/Video Separation
- **Taint-Labeled `ContentPart[]`**: Every part carries `kind` (`text | artifact_ref | transcript | citation | voice_event`), required `fallback_text`, and mandatory **`trust` (`owner | principal | untrusted`, default `untrusted`)**.
- **Point-in-Time Fork & Triple Composite FKs**: Every SQLite connection asserts `PRAGMA foreign_keys == 1`. `session_artifact_refs` enforces `(session_id, project_id)`, `(artifact_id, project_id)`, and `(session_id, first_event_id)` composite FKs, physically preventing cross-project leakage while isolating forked sessions from post-fork parent events (`LeanRein.SessionRun.fork_point_in_time_isolated`).
- **Voice/Video Separation**: Raw audio uses WebRTC / Voice WS exclusively (never SSE); `interrupt` targets `(run_id, utterance_id)` without disturbing sibling runs.

### Contract 2: Space Deletion ACLs (`personal_dm` vs `shared_channel`), 3-Layer Bot Identity & Signed Gateways
- **`personal_dm` vs `shared_channel`**: Users may delete their own DMs; deleting a shared channel requires project `owner / admin`. Shared-channel turns never auto-read personal DMs or private `USER.md`.
- **3-Layer Identity**: Isolates `channel_id × external_thread_id × sender`, re-verifying active project roles at both ingestion and approval time, with bidirectional HMAC-SHA256 (`timestamp + "." + raw_body`) on external Channel Gateways.

### Contract 3: Atomic Ordering Between Revocation / Egress Downgrade & Single-Winner Outbox (`external_effects`)
- `external_effects` binds `project_id` (mandatory FK), `target_kind`, `durable_payload_json`, single-winner `lease_owner`, and `effect_artifact_holds`.
- If project Egress is downgraded (`project_egress_downgrade_evicts_external`) or any member revokes `consent_external_ai` (`consent_revocation_cancels_prepared_peer_dispatch`) before dispatch begins, SQLite triggers atomically transition queued `prepared` rows to `canceled_before_dispatch` and wipe `durable_payload_json = NULL` (`LeanRein.SessionRun.outbox_single_winner_and_revoke_cancel`).

### Contract 4: 4-Principal Separation, 2-Axis Egress + Domain/Gate-0 Proxies & 6-Tier Reservation Budget
- **4-Principal Separation**: Independently records `requester_principal_id`, `connector_id`, `approver_principal_id`, and `billing_project_id`.
- **2-Axis Egress Enforcement**: Inference/voice obeys `inference_egress`, bots/connectors obey `channel_connector_egress`, general tools obey `min(inference, channel)`, and external cloud `peer_dispatch` requires `inference == 'cloud_allowed' ∧ channel != 'none'` in both Lean (`LeanRein.CapabilityRouter.egress_no_leak`) and SQLite triggers.
- **6-Tier Unsettled Reservation Budget & Quota Evacuation**: Enforces `spent + reserved <= cap` across `owner_daily >= project_daily >= automation_per_fire >= chain_max >= run_max >= step_max` (`LeanRein.BudgetLedger.no_overspend`, `LeanRein.BudgetLedger.parallel_unsettled_blocks_overrun`) and tracks subscription windows in `plan_quota_windows` (blocking new factory batches at `80%` and checkpoint-evacuating at `95%`, `LeanRein.BudgetLedger.quota_evacuates_before_exhaustion`).

### Contract 5: Cross-Family AI Collaboration (Including Official ACP) & Project-Scoped Frozen Excerpt Sharing
- **`transport × trust_zone` Soundness & Official ACP**: `vendor_api`, `a2a`, and `official_harness_acp` are locked to `external_cloud` and barred from `workspace_worktree` access (`LeanRein.CapabilityRouter.transport_zone_sound`). `official_harness_acp` binds a single human `owner_principal_id`, never reads OAuth tokens, and blocks multi-user account pooling at the Outbox trigger.
- **Six Collaboration Guards**: ① Safe transition to `waiting_human_checkpoint` on hop/budget limits (`LeanRein.AgentLoop.hop_limit_safe_checkpoint`), ② NULL-safe `NOT EXISTS` active human role checks + 1-time challenge consumption, ③ space-matched `lead_editor` with mandatory `editor_epoch` increment on handoff, ④ immutable `collab_rounds` + anti-spoofing `model_family` triggers (`LeanRein.ApprovalAcl.cross_family_quorum_sound`), ⑤ 5-target smoke-verified `release_ledgers` with post-publish auto-yank (`LeanRein.ApprovalAcl.release_requires_five_smoke_and_auto_yanks`), ⑥ `(share_id, project_id)` composite-FK frozen shares with irreversible `[deleted_by_author]` tombstone scrubbing (`LeanRein.SessionRun.share_same_project_and_frozen`, `LeanRein.SessionRun.tombstone_irreversible`).

An assigned editor must hold the space’s `lead_editor` role and match the connector’s model family when bound. Appointment (NULL to an editor), replacement and removal (an editor to NULL) require an increase of at least one in the integer `editor_epoch`. A jump of two is valid. With the same editor or two NULLs, the epoch may stay constant or increase. Lean’s `SSOTIr.editorChecks` supplies the Go predicate and both SQLite triggers.

A round must match the chain’s assigned editor and model family. The connector family takes precedence. If absent, the family recorded in `run_model_families` for that chain and editor applies. With neither binding, the chain match suffices. An empty string counts as a recorded value. Existing rounds reject all updates. Open a new round with the next number for any change. Lean’s `SSOTIr.roundRejected` supplies the Go decision, SQLite triggers and expected test outcomes.

When a chain balance differs from the ledger at startup, the store sums finalized reservation principals in one transaction. At 100,000 rows it probes the same cursor once more. A further row yields `truncated_unverifiable_history`. Integer overflow yields `overflow_unverifiable_history`. Both preserve the balance. An exact 100,000-row history remains eligible for the usual correction checks. A read error aborts reconciliation.

---

## 3. System Architecture & Core Go Modules

```text
┌───────────────────┐ ┌──────────────────────────┐ ┌──────────────────────┐ ┌─────────────────────────┐
│ CLI / SSH         │ │ Web / Mobile PWA         │ │ Biometric Edge/Phone │ │ Existing IDEs & Bot GWs │
│ (Bearer, No CORS) │ │ (Factory / Collab / Auth)│ │ (Zero-Secret WebAuthn│ │ (leanrein mcp-serve)    │
└─────────┬─────────┘ └────────────┬─────────────┘ └──────────┬───────────┘ └────────────┬────────────┘
          └────────────────────────┴─────────────┬────────────┴──────────────────────────┘
                                                 ▼
                 LeanRein Public API v1 (/api/v1/*)  [Internal /internal/v1/* isolated on loopback]
┌───────────────────────────────────────────────▼────────────────────────────────────────────────────┐
│                       LeanRein Core — Sovereign Multi-LLM Control Plane (Pure Go)                  │
│                                                                                                    │
│  [1. Ingress, 3-Layer Identity, Peer/Official-ACP Auth & Unified Authorization Matrix]             │
│   - internal/api        : /status(heartbeat/dropped-tools/denied-egress), /usage, /rewind, /mcp    │
│   - internal/channel    : channel_id x thread x sender isolation, bidirectional HMAC Gateway auth  │
│   - internal/principal  : peer_connectors(transport x zone / ACP), taint_class, risk_score_bps ACL │
│                                                                                                    │
│  [2. Pluggable Loop, Context Verification, Immutable Blind Review & Resumable Release Factory]     │
│   - internal/run        : Step loop (3-tier stall detector / DeterminismEnv), step_snapshots       │
│   - internal/session    : Fixed prefix cache order, SHA-pinned AGENTS.md, 80% verified compaction  │
│   - internal/topic      : Local topic segmentation, (share_id,project_id) FK share & tombstones    │
│   - internal/profile    : Versioned AgentProfile FK, memory_quarantine + skill_quarantine          │
│   - internal/automation : .leanrein/task.json, Gates 0-5, merge_queue, 5-asset release_ledgers     │
│                                                                                                    │
│  [3. Zero-SDK 3 Native Wire Protocols, Capability Router & 6-Tier Budget + Quota Ledger]           │
│   - internal/capability : stdlib net/http (openai_compat[Grok/OpenRouter/Local]/anthropic/genai)   │
│   - internal/router     : Jev/Local Decider, 1-slot preemption, 95% quota evacuation, weekly canary│
│   - internal/budget     : 6-tier (spent+reserved) reservation, dry_estimate(p50/p90), quota windows│
│                                                                                                    │
│  [4. Lean-Generated Config, Composite-FK Artifacts, Gate-0/Egress Proxies & Pure-Go SQLite Writer] │
│   - internal/config     : Lean-emitted default.leanrein.json + Owner Ceiling + auto-rollback       │
│   - internal/artifact   : (project_id, first_event_id) composite FK, safe detach, encrypted export │
│   - internal/connector  : Official MCP go-sdk (2026-07-28), mcp_servers SHA quarantine, Peer audit │
│   - internal/plugin     : Every-load SHA-256 verify, external_process JSON + wazero (2s hard kill) │
│   - internal/tools      : tools/*.json ACI, domain Egress Proxy, zero-secret Gate-0 SCM Proxy      │
│   - internal/store      : modernc/ncruces(+fts5.Register), PRAGMA fk=1, db/schema.sql single Writer│
└────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 4. Capability Routing, Single-Slot Guarantees & OS/Proxy Isolation

### 4.1 Timeout Separation, Quota Evacuation & Single-Slot Preemption
1. **Dial vs. Prefill Timeout Separation**: Decouples fast reachability probing (`probe_dial_timeout_ms = 200ms`) from large-context local prefill (`prefill_ttft_timeout_ms = 60,000ms`).
2. **Seamless Context Handover on Quota Exhaustion**: At `plan_quota_windows.used_bps >= 9500`, execution resumes from the last committed `Step` on an allowed local Tier C/D engine or alternate model family after compacting to the target's context ceiling.
3. **Single-Slot Preemption & ABBA Integrity**: Interactive turns always preempt background factory runs and benchmarks; any preempted Gate 4 ABBA trial is marked `invalidated_by_preemption` and re-run cleanly.

### 4.2 OS × Tool × Egress Enforcement Matrix

| Path / Tool | Egress Axis | OS Enforcement (macOS / Linux / Windows) | Credential, Domain & Gate-0 Controls |
| :--- | :--- | :--- | :--- |
| **LLM / STT / TTS / VLM** | `inference_egress` | Go `net.Dialer` per-connection CIDR/host check | API keys held strictly in core memory |
| **Bot Replies / Connectors** | `channel_connector_egress` | Go `net.Dialer` + allowlist + Outbox | Core OAuth / OS Keychain only |
| **External AI Peers / Official ACP (`peer_dispatch`)** | `inference == cloud_allowed ∧ channel != none` | Core `peer_connectors` / unmodified official CLI (`official_harness_acp` 1-user-1-account) | Consented Peer Dispatch Packet only (`packet_sha256` logged; zero token relay) |
| **`bash` / `stdio MCP` / `CDP Browser`** | `min(inference, channel)` | **macOS**: `sandbox-exec` Seatbelt + `Setsid` PGID<br>**Linux**: `unshare -n` + Landlock + `Setsid` (optional external `gVisor runsc`)<br>**Windows**: WFP network block + AppContainer/Restricted Token + Job Object | Direct network & DNS completely blocked. Traffic routes solely via core **Egress Proxy** (`/status.egress_denied_recent[]` & `leanrein egress suggest`) and **Gate-0 SCM Proxy**. Fail-closed before launch if unavailable. |

---

## 5. Self-Documented JSON SSOT & SQLite Kernel DDL Architecture

Following *Deterministic First, Prose Last*, the ~1,520 lines of raw JSON and SQLite DDL previously embedded in prose are extracted into machine-checked SSOT artifacts verified continuously by Gate 1 and Gate 3.

### 5.1 Self-Documented JSON Configuration Schema (SSOT: [spec/LeanRein/ConfigSchema.lean](spec/LeanRein/ConfigSchema.lean) → [config/default.leanrein.json](config/default.leanrein.json))

Every configuration leaf carries four mandatory fields (`Description`, `Range`, `Default`, `Setting`), emitted via `lake exe leanrein-gen --emit ../config/default.leanrein.json` and verified for zero drift via `--check` (`LeanRein.ConfigSchema.canonical_leaf_count` proves all 22 leaves; `LeanRein.ConfigSchema.ceiling_monotone` and `LeanRein.ConfigSchema.ceiling_idempotent` prove Owner Ceiling monotonicity and idempotence).

| Section | Configuration Keys (22 Leaves Total) | Default & Governance Role |
| :--- | :--- | :--- |
| **`server`** (5) | `deployment_mode`, `bind_addr`, `internal_admin_addr`, `allowed_origins`, `trusted_lan_cidrs` | Separates public `127.0.0.1:8420` from internal `127.0.0.1:8421`, enforces `same-origin` CSRF protection, and defines trusted LAN/Tailscale CIDRs. |
| **`security`** (3) | `max_inference_egress`, `max_channel_connector_egress`, `daily_cloud_budget_micro_usd` | **Owner Ceiling**: Non-overridable upper bound on 2-axis Egress and daily cloud spend (default `\$5.00/day`, 10% reserved for interactive turns). |
| **`egress_proxy`** (2) | `allowed_domains`, `unknown_domain_action` | Suffix-matched domain allowlist for sandboxed subprocesses and default `"deny"` policy on unknown hosts. |
| **`routing`** (5) | `probe_dial_timeout_ms`, `prefill_ttft_timeout_ms`, `min_decision_conf_bps`, `min_output_quality_bps`, `reserved_interactive_slots` | Separates `200ms` liveness probe from `60s` prefill TTFT, sets `7500 bps` Jev confidence & `7000 bps` quality escalation thresholds, reserves interactive GPU slot. |
| **`collab_and_factory`** (7) | `max_collab_hops`, `default_chain_budget_micro_usd`, `max_auto_issues_per_day`, `heartbeat_interval_sec`, `loop_window_size`, `loop_repeat_threshold`, `stall_window_steps` | Caps delegation at `3` hops and `\$1.00`/chain, limits automated Scout issues to `3/day`, `60s` heartbeat, 5-in-10 ping-pong & 8-step semantic stall halt. |

### 5.2 SQLite Kernel DDL Architecture (SSOT: [db/schema.sql](db/schema.sql) / Test Suite: [tests/sqlite_adversarial_test.py](tests/sqlite_adversarial_test.py))

The schema comprises **`51` regular tables + `2` `tokenize='trigram'` FTS5 virtual tables (`61` total `sqlite_master` tables) and `48` triggers**. Builds using the `ncruces/go-sqlite3` fallback tag must invoke `sqlite3.AutoExtension(fts5.Register)` (`github.com/ncruces/go-sqlite3/ext/fts5`) prior to opening connections.

| Domain Group | Core Tables ([db/schema.sql](db/schema.sql)) | Key Triggers & Composite-FK Invariants (48 Triggers Total) |
| :--- | :--- | :--- |
| **0. Principals & AI Peers** | `principals`, `peer_connectors` | `transport × trust_zone` `CHECK`, `ai_peer_requires_connector_*`, `acp_owner_must_be_human_*` (1-human-1-account official ACP binding). |
| **1–3. Projects & Spaces** | `projects`, `project_members`, `agent_profiles`, `sessions`, `space_members` | `ai_peer_no_admin_*`, sole-owner guard `project_last_owner_guard_*`, `revoke_cascades_space_members`, external/ACP `workspace_worktree` block `space_member_guard_*`. |
| **4–5. Collab, Runs & Taint** | `collab_chains`, `collab_rounds`, `run_model_families`, `runs`, `step_snapshots`, `collab_hops`, `review_verdicts` | `spent + reserved <= budget`, `editor_epoch` increment `chain_lead_editor_guard_*`, `collab_round_immutable`, anti-spoof/self-review `verdict_guard_*`, `runs_taint_monotonic`. |
| **6–7. Events, FTS5 & Shares** | `events`, `events_fts`, `run_spans`, `artifacts`, `session_artifact_refs`, `topics`, `topic_spans`, `topic_shares`, `topic_share_items`, `topic_share_items_fts` | CJK+ASCII `trigram` FTS5 sync, safe detach `topic_bd_detach_shares` / `artifact_bd_detach_share_items`, irreversible `[deleted_by_author]` tombstone scrub `topic_share_item_bounds_*`. |
| **8. Channels & Outbox** | `channel_installations`, `channel_conversations`, `channel_principals`, `channel_deliveries`, `external_effects`, `effect_artifact_holds` | `peer_dispatch_egress_guard_*` (2-axis egress & ACP owner-run check), `project_egress_downgrade_evicts_external`, `consent_revocation_cancels_prepared_peer_dispatch`. |
| **9. Quarantine & Quotas** | `connectors`, `plan_quota_windows`, `mcp_servers`, `mcp_tool_pins`, `memory_quarantine`, `skill_quarantine`, `plugins`, `automations`, `automation_fires` | Mandatory `artifact_sha256` for `stdio` MCP servers (MIOU startup-malware defense), `(automation_id, fire_slot_key)` idempotency. |
| **10. Biometrics & Approvals** | `merge_policies`, `merge_queue`, `paired_devices`, `owner_playbooks`, `approval_challenges`, `approvals` | Wearable visual-diff spoofing block `paired_device_guard_*`, NULL-safe `NOT EXISTS` role check + 1-time challenge atomic consumption + external-taint delegated release block `approvals_human_role_guard_*`. |
| **11. 5-Target Release & Usage** | `release_ledgers`, `release_asset_receipts`, `release_rechecks`, `defect_gate_ledger`, `usage_ledger`, `snapshot_locks`, `push_subscriptions` | All 5 Tier-1 binaries (`<= 30 MiB`) `smoke_verified` gate `release_ledger_guard_*`, post-publish receipt lock `release_receipt_after_publish_*`, failed recheck auto-yank `release_recheck_auto_yank`. |

---

## 6. Public API v1, Transparency, Step Rewind & Inbound MCP

### 6.1 Public LeanRein API (`/api/v1/*`) & Loopback Internal Admin API (`/internal/v1/*`)
- **Project, Member & Peer Management**: `GET/POST/PUT/DELETE /api/v1/projects`, `/api/v1/projects/{id}/members`, `/api/v1/peer-connectors`, `/api/v1/merge-policies`, `GET /api/v1/releases`.
- **`GET /api/v1/status` (Transparency Endpoint)**: Returns `state`, `last_heartbeat_at` (`> 180s` stale warning), `continues_if_laptop_closed`, plus ① `tools_dropped[]`, ② `egress_denied_recent[]` (paired with `leanrein egress suggest`), ③ `instruction_files[]` (`AGENTS.md` `principal | untrusted` pin status), and ④ `model_regression_suspected` (weekly canary alert).
- **`GET /api/v1/usage` (`leanrein usage --json` / `leanrein prompt-size`)**: Reports 6-tier `spent + reserved` balances, `plan_quota_windows` (5h rolling, weekly, monthly credits), and fixed per-turn prompt token breakdown.
- **Runs, Dry-Run Cost Estimation & Step Rewind**: `POST /api/v1/sessions/{id}/runs` (`202 Accepted`; `?dry_estimate=true` returns historical `p50 / p90` cost without executing), `GET /api/v1/runs/{run_id}` (`410` after deletion), `GET /api/v1/runs/{run_id}/trace`, `POST /cancel`, `POST /interrupt`, and **`POST /api/v1/runs/{run_id}/rewind`** (restores worktree to pre-write `step_snapshots.tree_sha`, undoing arbitrary Bash mutations).
- **Biometric Paired Devices & 1-Time Challenge Approvals**: `POST /api/v1/runs/{run_id}/takeover`, `/return-control`, `GET/POST/DELETE /api/v1/devices`, `POST /api/v1/approvals/{approval_id}/challenge`, `POST /api/v1/approvals/{approval_id}`.
- **Bidirectional MCP & Supporting Endpoints**: **`POST /api/v1/mcp`** and CLI **`leanrein mcp-serve --project <id>`** (§12.7), `/search`, `/artifacts`, `/sessions`, `/topics`, `/topics/share`, `/export`, `/voice/sessions`, `/channels`, `/profiles`, `/connectors`, `/plugins`, `/automations`, `/memory/quarantine`, `/skills/quarantine`, `/config`, `/health`, `POST /internal/v1/automations/tick`. Breaking v1 changes are forbidden; deprecations carry a minimum `90-day` dual-support window.

### 6.2 Lossless SSE Catch-Up & Overflow Recovery
Starts live subscription first → replays `K < event_id <= W` → emits `replay_sync { watermark_event_id: W }` → drops duplicate deltas `<= W` → atomically replaces turns by `(run_id, turn_seq)`, converging deterministically after disconnects.

---

## 7. Surface Architecture & Tier E (Cloudflare Computer) Gate

### 7.1 Three Unified Surfaces Over API v1
1. **Portable Voice & WebAuthn Hub**: Zero vendor secrets on edge devices; devices capable of direct WebAuthn UV / device-key challenge signing complete `hardware_biometric` high-risk approvals standalone, while vendor-cloud-relayed wearables (e.g., Muse Charm) operate at `session_token` assurance and forward `>= 7500 bps` challenges to the owner's smartphone.
2. **Governed CLI & IDE MCP Broker (`leanrein mcp-serve --project <id>`)**: Bridges Antigravity, Claude Code, and other IDEs to Grok, GPT, OpenRouter, and local 100B GPUs under full SQLite egress/consent/budget enforcement.
3. **Autonomous Factory & Collab PWA (`<= 3,000` LOC, `<= 200 KB`)**: Displays frozen topic shares, `continues_if_laptop_closed`, `tools_dropped[]`, blind `collab_rounds` diffs, and OTLP-compatible `run_spans`.

### 7.2 Tier E "My Own Agent on Cloudflare Computer" Criteria (Phase 5 Independent Gate)
Independently verifies: ① full request envelope persistence in Durable Object SQLite prior to `202 Accepted`, ② `writer_epoch` fencing across DB writes, snapshots, and new external side effects, ③ active-run hibernation protection with one-shot `Alarm` re-arming, and ④ instant 0-second revocation blocking new `GET` / `Range` artifact reads.

---

## 8. Formal Verification Scope (Compiled Lean 4 Theorems) & `Gates 0–5`

### 8.1 Mapping Between All 23 Compiled Lean 4 Theorems, Go Packages & `DeterminismEnv`

[spec/LeanRein.lean](spec/LeanRein.lean) verifies at compile time (`run_meta`) that every theorem listed below exists in the Lean 4.36.0 kernel environment as a genuine `ConstantInfo.thmInfo` with zero `sorry` and zero custom axioms. Go packages connect to these specifications via **`DeterminismEnv`** (`Clock`, `IDGen`, `ParallelOrder`, `ExternalResponses`, `ApprovalCancelSeq`) in `spec-oracle` differential tests and `go test -race` crash-replay tests.

| Lean 4 Module | Compiled Theorems (`spec/LeanRein/*.lean`) | Go Package / SQLite Trigger Enforcement | Proven Invariant |
| :--- | :--- | :--- | :--- |
| **`ConfigSchema`** | `LeanRein.ConfigSchema.ceiling_monotone`<br>`LeanRein.ConfigSchema.ceiling_idempotent`<br>`LeanRein.ConfigSchema.canonical_leaf_count` | `internal/config.ResolveEffective`<br>`leanrein-gen --check` | Effective 2-axis Egress & daily budget never exceed Owner Ceiling, projection is idempotent, and all 22 leaves match SSOT. |
| **`AgentLoop`** | `LeanRein.AgentLoop.terminates`<br>`LeanRein.AgentLoop.stall_halts_after_warning`<br>`LeanRein.AgentLoop.hop_limit_safe_checkpoint` | `internal/run.ExecuteLoop`<br>`collab_chains` `CHECK` | Loop halts strictly at `maxTurns`, 8-step semantic stall halts with `loopDetected` after warning, and hop/budget limits transition safely to `waitingHumanCheckpoint`. |
| **`CapabilityRouter`** | `LeanRein.CapabilityRouter.transport_zone_sound`<br>`LeanRein.CapabilityRouter.egress_no_leak` | `internal/capability`, `space_member_guard_*`, `peer_dispatch_egress_guard_*` | External transports (`vendorApi`, `a2a`, `officialHarnessAcp`) lock to `externalCloud` without `workspaceWorktree`, and external dispatch requires `cloudAllowed`, non-`none` channel egress, enabled connector, and unanimous consent. |
| **`BudgetLedger`** | `LeanRein.BudgetLedger.no_overspend`<br>`LeanRein.BudgetLedger.parallel_unsettled_blocks_overrun`<br>`LeanRein.BudgetLedger.quota_evacuates_before_exhaustion` | `internal/budget.Reserve6Tier`<br>`plan_quota_windows` | All 6 budget tiers preserve `spent + reserved <= cap`, concurrent unsettled reservations block parallel overruns, and `>= 9500 bps` quota usage triggers `checkpointAndEvacuate`. |
| **`SessionRun`** | `LeanRein.SessionRun.fork_point_in_time_isolated`<br>`LeanRein.SessionRun.share_same_project_and_frozen`<br>`LeanRein.SessionRun.tombstone_irreversible`<br>`LeanRein.SessionRun.outbox_single_winner_and_revoke_cancel` | `internal/session`, `internal/topic`, `topic_share_item_bounds_*`, `external_effects` | Post-fork parent events remain invisible to forks, shared snapshots stay within the project and freeze at `maxSeq`, tombstones are irreversible, and Outbox leases admit at most one worker while canceling on revocation/downgrade. |
| **`ApprovalAcl`** | `LeanRein.ApprovalAcl.taint_monotonic`<br>`LeanRein.ApprovalAcl.write_local_no_approval_fatigue`<br>`LeanRein.ApprovalAcl.high_risk_requires_fresh_biometric_challenge`<br>`LeanRein.ApprovalAcl.delegated_policy_blocks_external_taint_release`<br>`LeanRein.ApprovalAcl.cross_family_quorum_sound`<br>`LeanRein.ApprovalAcl.release_requires_five_smoke_and_auto_yanks` | `runs_taint_monotonic`, `approvals_human_role_guard_*`, `collab_round_*`, `verdict_guard_*`, `release_ledger_guard_*`, `release_recheck_auto_yank` | Monotonic taint escalation, isolated worktree `write_local = 1500 < 2500` (zero approval fatigue), `>= 7500` single-device approval requires `hardwareBiometric` + fresh challenge, delegated policies block external-tainted releases, cross-family blind quorum soundness, and 5-target release gate + auto-yank. |
| **`HashEdit`** | `LeanRein.HashEdit.atomic_preserve_on_mismatch`<br>`LeanRein.HashEdit.rewind_restores_exact_tree` | `internal/tools.ApplyHashEdit`<br>`POST /api/v1/runs/{id}/rewind` | Any `LINE#HASH` mismatch preserves the original buffer byte-for-byte, and step rewind deterministically restores the saved git `tree_sha`. |

### 8.2 `Gates 0–5` Machine Gate Specification (Manifest: [ci/gates_manifest.json](ci/gates_manifest.json) / Runner: [scripts/check_all_gates.sh](scripts/check_all_gates.sh))

- **Gate 0 (`Immutable Trust Core`, [ci/trust_core.paths](ci/trust_core.paths))**: Protects `spec/**/*.lean`, `db/schema.sql`, `config/default.leanrein.json`, `api/openapi.v1.yaml`, `capability/catalog.json`, `config/rubrics/**`, `ci/**`, `scripts/check_all_gates.sh`, `tests/{goldens,planted_faults}/**` (including unauthorized `t.Skip` injection detection), `CODEOWNERS`, and `.leanrein/{task,trusted_instructions}.json`. Modifications require interactive human-owner `trust_core_override` (`>= 9500 bps`, `visual_diff_capable = 1`, 15m idle expiry).
- **Gate 1 (Formal & Codegen)**: `cd spec && lake build` + `python3 ci/check_lean_axioms.py` (`0 sorry`, `0` custom axioms) + `lake exe leanrein-gen --check ../config/default.leanrein.json`.
- **Gate 2 (Hygiene, Bloat Guard & 4-Doc Sync)**: [Audited implementation](doc/Audit.md) `<= 15,000` LOC (each review unit `<= 2,000` LOC) (`<= 500` LOC/file), `go.mod` direct `require <= 20` (`0` external LLM SDKs), MIT/Apache-2.0/BSD-3-Clause only, all 5 Tier-1 binaries `<= 30 MiB` with cold start `p95 <= 50ms`, and 12-chapter JP/EN × MD/HTML synchronization check.
- **Gate 3 (Oracle, Per-Target Pure-Go SQLite & Planted-Fault `>= 90%`)**: `python3 tests/sqlite_adversarial_test.py` (51 regular + 2 FTS5 tables, 48 triggers) plus per-target binary CJK `trigram` FTS5, MCP `2026-07-28` round-trip, `wazero` 2s forced cancellation, OS sandbox secret-read denial, and hidden Planted-Fault mutant kill rate `>= 90%`.
- **Gate 4 (Statistical ABBA)**: Mandatory interleaved ABBA for SQLite Writer/FTS (`webrtc_voice_slo` and non-GPU `gpu_abba` explicitly `not_applicable` in v1 Phase 3).
- **Gate 5 (Red-Team Eval, Approval-Fatigue Budget & Weekly Canary)**: `pass^4`, overhead ratio `<= 1.20x` vs. minimal reference harness, median `approvals_per_resolved_issue <= 3`, and weekly endpoint regression canary.

---

## 9. Go Repository Layout

```text
leanrein/
├── cmd/leanrein/main.go        # serve / mcp-serve / devices / status / usage / prompt-size / egress / rewind / chat / run / approve / automation / plugin
├── internal/
│   ├── config/                 # Self-Documented JSON (default.leanrein.json), Owner Ceiling, auto-rollback
│   ├── principal/              # peer_connectors(transport x zone / ACP), taint_class, risk_score_bps ACL
│   ├── api/                    # Public(/api/v1: /status, /usage, /rewind, /runs/{id}/trace & takeover, /mcp) / Internal split, SSE
│   ├── session/                # Fixed prefix cache order, .leanrein/trusted_instructions.json, 80% verified compaction
│   ├── topic/                  # Local topic segmentation, (share_id,project_id) FK share, safe detach & tombstones
│   ├── run/                    # Reference ReAct loop (3-tier stall detector), DeterminismEnv log, step_snapshots, collab_rounds
│   ├── artifact/               # (project_id, first_event_id) composite FK, TTL GC, encrypted export
│   ├── capability/             # Zero-SDK stdlib net/http 3 wire dialects (openai_compat/anthropic_messages/google_genai)
│   ├── router/                 # Jev/Local Decider, 1-slot preemption, plan_quota_windows 95% evacuation, weekly canary
│   ├── budget/                 # 6-tier (spent+reserved) ledger, dry_estimate(p50/p90), subscription quota tracking
│   ├── profile/                # Versioned AgentProfile FK, memory_quarantine + skill_quarantine
│   ├── channel/                # channel_id x thread x sender isolation, official signatures + bidirectional HMAC Gateway
│   ├── connector/              # Official modelcontextprotocol/go-sdk (2026-07-28), mcp_servers SHA quarantine, Peer audit
│   ├── plugin/                 # Every-load SHA-256 verify, no auto-update, external_process JSON + wazero (2s kill)
│   ├── automation/             # .leanrein/task.json, Gates 0-5, collab_rounds quorum, merge_queue, 5-asset release_ledgers
│   ├── tools/                  # tools/*.json ACI, domain Egress Proxy, zero-secret Gate-0 SCM Proxy, hash_edit
│   ├── store/                  # modernc v1.64+ default + ncruces v0.38+ (fts5.Register), PRAGMA fk=1, db/schema.sql Writer
│   └── cli/                    # CLI subcommands
├── spec/                       # Gate 0: Lean 4.36.0 formal proofs (LeanRein.lean + 7 modules + leanrein-gen)
├── db/schema.sql               # Gate 0: Canonical SQLite 3 DDL (51 regular tables + 2 FTS5 + 48 triggers)
├── config/default.leanrein.json# Gate 0: Lean-emitted 22-leaf Self-Documented JSON
├── capability/catalog.json     # Gate 0: Model IDs, model_family, pricing, URLs, R1-R7 risk indicators
├── web/                        # Lightweight PWA (<=3,000 LOC / <=200 KB)
├── deploy/cloudflare/          # Phase 5: Durable Object pre-202 Gatekeeper (<=300 LOC)
├── ci/                         # Gate 0: trust_core.paths, gates_manifest.json, check_lean_axioms.py
├── scripts/check_all_gates.sh  # Unified Gate 0-3 verification runner
├── tests/                      # sqlite_adversarial_test.py, goldens/, planted_faults/, evals/canary/
└── ARCHITECTURE.{md,html,en.md,en.html}, CREDITS.md, CODEOWNERS, go.mod
```

---

## 10. Implementation Phases & v1 Acceptance Criteria

| Phase | Scope | Mandatory Acceptance Criteria |
| :--- | :--- | :--- |
| **Phase 0: Contract Freeze, Lean 4 & Pure-Go SQLite** | `spec/LeanRein/*.lean` (23 theorems), `db/schema.sql` (51+2 tables, 48 triggers), `config/default.leanrein.json`, `scripts/check_all_gates.sh` | `lake build` (`0 sorry`, `0` custom axioms), `leanrein-gen --check`, all adversarial SQLite trigger tests green, CJK `trigram` FTS5 verified on all 5 Tier-1 binaries (`<=30 MiB`, `p95<=50ms`). |
| **Phase 1–2: 3 Wire Dialects, WebAuthn Hub & Governed MCP Broker** | Stdlib `net/http` 3 dialects, `paired_devices` + `approval_challenges`, `leanrein mcp-serve --project`, `taint_class`, `/rewind` | 1-time WebAuthn challenge approval (replay/revoked device rejected by DB), IDE `mcp-serve` calls blocked from cloud egress in LAN-only projects, zero-fatigue `write_local` coding. |
| **Phase 3: Containment Proxies, Cross-Family Collab & 5-Asset Release (v1 Ship)** | OS sandboxes (incl. Windows WFP/AppContainer), Egress/Gate-0 SCM proxies, `peer_connectors`, `collab_rounds`, `merge_queue`, `release_ledgers` | 100% sandbox secret-read denial, instant Outbox wipe on egress downgrade/consent revocation, cross-family quorum → merge → 5-target smoke verification → failed recheck auto-yank. |
| **Phase 4: WebRTC Voice SLO & Weekly Canary (v1.x)** | WebRTC Barge-in latency tuning, staged `owner_playbooks`, weekly canary | Barge-in `p95 <= 300ms` & first audio `p95 <= 1,500ms` ABBA, Planted-Fault `>=90%`, overhead `<=1.20x`. |
| **Phase 5: Tier E Cloud Deployment (Independent Gate)** | Cloudflare Computer: pre-`202` DO envelope, `writer_epoch` fencing, 0s revocation | Forced VM kill during concurrent runs recovers cleanly from DO SQLite with zero duplicate external replies. |

---

## 11. Agent Execution, 3 Native Wire Protocols, Zero Approval Fatigue & Supply-Chain Quarantine

### 11.1 Step Loop & 3-Tier Loop / Semantic Stall Detector (`LeanRein.AgentLoop`)
- `1 Step = 1 model invocation + tool batch`, pausing cleanly when `human_takeover == 1`.
- Detects: ① **3 consecutive** identical `(tool_name, canonical_args_hash)` calls, ② **5 occurrences within a 10-call sliding window** (A↔B ping-pong), and ③ **8 consecutive steps without a new `verify_cmd` pass, unseen worktree `tree_sha`, or new `Artifact`** (or `tree_sha` A→B→A cycle). Injects one warning, then halts deterministically with `loop_detected` (`LeanRein.AgentLoop.stall_halts_after_warning`).

### 11.2 Fixed Prefix-Cache Ordering, SHA-Pinned `AGENTS.md` & Fact-Checked Compaction
- Locks prompt prefix order to `[1. System] → [2. Tools] → [3. AgentProfile] → [4. AGENTS.md] → [5. Memory] → [6. Compaction Summary] → [7. Recent Turns]`. Only `AGENTS.md` matching the owner-approved blob SHA in `.leanrein/trusted_instructions.json` receives `trust = 'principal'` (`taint_class = 'repo_pinned'`); unapproved edits stay `trust = 'untrusted'` and surface in `/status.instruction_files[]`.
- At 80% context compaction, ground-truth facts (pending approval IDs, file diffs, HEAD SHA) are injected mechanically from SQLite/git and cross-checked via `compaction_verify` on the next step.

### 11.3 Zero External SDKs — 3 Native `net/http` Wire Dialects (~1,000 LOC)
1. **`openai_compat` (Chat Completions & AAIF `Open Responses` SSE)**: Single driver covering OpenAI, xAI Grok, **OpenRouter (200+ models with provider routing & exact generation cost lookup)**, DeepSeek, and every local engine (`LeanSonic`, `llama.cpp`, `Ollama`, `vLLM`, `SGLang`, `MLX`, `Workers AI`).
2. **`anthropic_messages`**: Native Claude `/v1/messages` (`cache_control` breakpoints, `thinking` blocks, streaming `tool_use` assembly).
3. **`google_genai`**: Native Gemini REST/SSE (`inlineData` / `fileData` multimodal, thought signatures, function declarations).

### 11.4–11.8 Monotonic `taint_class`, Egress/Gate-0 SCM Proxies & 6-Tier Reservations
- **Monotonic `taint_class`**: Enforces `none (0) < repo_pinned (1) < external (2)` via `LeanRein.ApprovalAcl.taint_monotonic` and `runs_taint_monotonic`; tainted `memory_write` calls divert to `memory_quarantine`.
- **Egress & Gate-0 SCM Proxies**: Subprocesses hold zero credentials and zero direct network/DNS sockets; SCM Proxy blocks `ci/trust_core.paths` mutations, blocks direct `main` pushes, and caps open/daily agent PRs (`max_open_agent_prs = 3`, `max_agent_prs_per_day = 5`) to prevent reviewer overload.
- **6-Tier Reservation Ledger**: Atomically verifies `spent + reserved + req <= cap` across all 6 tiers before dispatch and supports `?dry_estimate=true` (`p50 / p90`).

### 11.9 Zero-Fatigue `risk_score_bps` & MIOU Supply-Chain Quarantine (`wazero` 2s Kill)
- **Formula**: `risk_score_bps = max(action_floor_bps, min(10000, base + boundary_taint_penalty + target_bonus))`. Inside an isolated `git worktree`, `write_local` carries `boundary_taint_penalty = 0`, keeping its score at `1500 bps < 2500` (auto-allowed without approval prompts under any taint class, `LeanRein.ApprovalAcl.write_local_no_approval_fatigue`) while recording pre-write `step_snapshots` for instant `/rewind` (`LeanRein.HashEdit.rewind_restores_exact_tree`).
- **High-Risk Biometric Approvals (`7500 .. 10000`)**: `scm_merge (7500)`, `scm_release (7500)`, and `trust_core_override (9500)` require core-verified WebAuthn/device-key signatures (`hardware_biometric`) consuming an unspent `approval_challenges` row in the same SQLite transaction (`>= 9500` enforces `<= 15m` idle expiry; `trust_core_override` enforces `visual_diff_capable = 1`).
- **MIOU Startup-Malware Defense**: `stdio` MCP servers verify `mcp_servers.artifact_sha256` on every launch and run first-time `quarantined` discovery inside a network-cut sandbox (isolating to `incompatible_isolated` on any pre-`tools/list` network or unauthorized FS write). Plugins re-verify SHA-256 on every load with auto-update banned; `wazero` hooks enforce `WithCloseOnContextDone(true)` 2-second hard termination.

---

## 12. Cross-Family Peers, Official ACP, Immutable Blind Review, Unified Auth Matrix, 5-Target Auto-Yank Release & Governed MCP Broker

### 12.1–12.4 Official ACP Isolation & Roster-Frozen Cross-Family Blind Review (`collab_rounds`)
- **Official Unmodified Harness `official_harness_acp`**: Invokes only user-installed, officially signed-in first-party CLIs over ACP/headless, bound 1-to-1 to a human `owner_principal_id`, never reading or relaying OAuth tokens, and restricted to `artifact_only / reviewer`. Any ToS-related `403` immediately sets `enabled = 0` with zero automatic retries to protect user accounts.
- **Immutable Blind Review & Distinct-Family Quorum**: Opening a review round freezes `(chain_id, round_no, target_sha256, lead_principal_id, lead_model_family, required_reviewers_json, min_distinct_families)` in `collab_rounds` (`collab_round_immutable`), while `verdict_guard_*` blocks self-reviews and `model_family` spoofing. Quorum requires every required reviewer accounted for, `request_changes == 0`, `P0/P1 == 0`, `approve >= 2`, and $|F| \ge \text{min\_distinct\_families}$ (default `2`) where $F = \{\text{lead\_model\_family}\} \cup \{v.\text{model\_family} \mid v.\text{verdict} = \text{'approve'}\}$ (`LeanRein.ApprovalAcl.cross_family_quorum_sound`).

### 12.5 Unified Single-Table Action Authorization Matrix

| Action (`target_kind` / `action_scope`) | `taint_class = 'none'` | `taint_class = 'repo_pinned'` | `taint_class = 'external'` | `merge_policies` (`delegated_policy`) | Required Active Role & DB/Proxy Invariant |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Isolated Worktree Edit** (`write_local`) | Auto-allow (`1500`) | **Auto-allow (`1500`)** | **Auto-allow (`1500`)** | Not needed (auto) | Pre-write `step_snapshots` + instant `rewind` |
| **Same-Thread Reply** (`channel_reply`) | Auto-allow | Auto-allow | **Auto-allow** (same thread) | Not needed (auto) | Approval only if exposing new local file |
| **Cross-Channel Forward** (`channel_forward`) | First-time `interactive` | Every-time `interactive` | **Every-time `interactive`** | **Forbidden** | Active project `member` or higher |
| **Automated Scout Issue** (`scm_issue`) | Auto (`<=3/day`) | Auto (schema-checked) | `interactive` approval | Non-core within cap | Dedup + SPDX license provenance |
| **Branch Push / PR** (`scm_push`, `scm_pr`) | Auto on `leanrein/*` | Within cap (`open<=3, <=5/d`) | **`interactive` on PR open** | Non-core Draft PR only | `main` push blocked; Review Packet required |
| **PR Merge** (`scm_merge`) | `owner` `interactive` / policy | `owner` `interactive` / policy | `owner` `interactive` / policy | **Non-core only** (owner active, `<=30d`) | Serial `merge_queue` + all Gates `passed` + cross-family quorum |
| **Git Tag & Release** (`scm_release`) | `owner` `hardware_biometric` / policy | `owner` `hardware_biometric` / `merge_and_release` | **`owner` `hardware_biometric` 1-time challenge only (no policy)** | **Allowed only when `taint != external`** | Same-project `tag:vX.Y.Z` approval + all 5 assets `smoke_verified` |
| **Gate-0 Trust Core Edit** (`trust_core_override`) | **`owner` visual-diff + biometric** | **`owner` visual-diff + biometric** | **`owner` visual-diff + biometric (15m)** | **Strictly Forbidden (DB CHECK)** | `visual_diff_capable=1` + 1-time challenge + ledger entry |

### 12.6 Serialized Merge Queue, Immutable Published Receipts & Auto-Yank Release Verification
- `merge_queue` enforces at most one live entry per `(project_id, pr_ref)` (`merge_queue_one_live_entry`) and requires an approved `scm_merge` row before `status = 'merged'`.
- Transitioning `release_ledgers` to `published` is blocked until all 5 Tier-1 platform binaries (`<= 30 MiB` each) reach `smoke_verified` in `release_asset_receipts`; once `published`, those 5 receipts become `UPDATE`/`DELETE`-immutable. Any subsequent failed `release_rechecks` row (`check_status != 'passed'`) fires `release_recheck_auto_yank` in the same transaction, automatically transitioning the release to `yanked`.

Only a hash mismatch or failed download on a published release changes both its stage and smoke status to `yanked`. All other combinations preserve both columns. The API and automated rechecks roll back the evidence and parent update if the trigger disagrees with the generated Go decision. A single Lean definition generates the SQL, Go and 18 expected results across six stages and three outcomes.

Publication sets `release_ledgers.published_at` exactly once. Withdrawal preserves the original timestamp and all five asset receipts. Deleting or replacing their parent is also blocked. A draft withdrawn before publication has no timestamp and its receipts remain editable. Go and SQLite use the same Lean rule over the stage and the presence of a timestamp.

Stop the Go service and back up its state directory before upgrading. First startup migrates known trigger definitions. To roll back, restore the pre-upgrade backup. Migration cannot reconstruct deleted records or timestamps. Check previously withdrawn releases against the original publication records.

### 12.7 Governed IDE Multi-LLM MCP Broker & Inbound Scheduler Contract (`leanrein mcp-serve` / `POST /api/v1/mcp`)
1. **Toolset A (Governed Multi-LLM Broker for IDEs: `consult_peer` / `run_cross_family_review` / `list_models_and_quota`)**: `leanrein mcp-serve --project <id>` pins the billing and workspace project scope at launch, routing every outbound model call through `external_effects(target_kind='peer_dispatch')` 2-axis Egress triggers, member consent checks, and 6-tier budget reservations. Context files are read directly by the core from allowed workspace paths (excluding `.env`, `secrets/**`, and credentials), and responses return tagged as `trust = 'untrusted'` with `packet_sha256`.
2. **Toolset B (Inbound External Schedulers: `start_scheduled_task` / `get_run_status` / `collect_run_result`)**: Treats all inbound `params` as `trust = 'untrusted'` (`taint_class = 'external'`), returns the existing `run_id` idempotently on matching `(automation_id, fire_slot_key, params_sha256)`, rejects conflicting `params_sha256` with `409 Conflict`, and re-verifies active non-revoked membership before delivering results.
