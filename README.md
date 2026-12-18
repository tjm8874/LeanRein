# LeanRein

**[LeanRein v2.0.2](native/README.md)** is an AI agent harness written in Lean 4. Its [v2 API](native/openapi.v2.json) starts model calls, streams output, cancels work, accounts for usage and recovers durable state after a restart. The primary release target is Linux amd64.

[Linux release](https://github.com/tjm8874/LeanRein/releases/tag/v2.0.2) · [Start the service](native/README.md) · [日本語](native/README.ja.md) · [Go comparison](native/comparison/README.md)

**Existing Go installations** can keep using [v1.19.0](https://github.com/tjm8874/LeanRein/releases/tag/v1.19.0). Pin v1 if you depend on its 72 operations, GUI or MCP endpoint. v2 uses a separate API and state directory. The six sections below describe the Go line.

**English (`README.md`)** ｜ **[日本語 (`README.ja.md`)](./README.ja.md)** ｜ **[Architecture Spec (EN MD)](./ARCHITECTURE.en.md)** ｜ **[Architecture Spec (EN HTML)](./ARCHITECTURE.en.html)** ｜ **[詳細設計書 (日本語 MD)](./ARCHITECTURE.md)** ｜ **[詳細設計書 (日本語 HTML)](./ARCHITECTURE.html)**

---

## 1. Why Build a New Harness From Scratch?

Existing AI coding tools and local agent frameworks hit **four practical walls** for developers and small teams:

1. **Too Large to Audit (Bloat & Black-Box Dependencies)**  
   Many TypeScript / Electron / Tauri agent apps span thousands of files, ship ~200 MB bundles, and pull dozens of vendor SDKs. When a tool has access to your repositories and machine, a codebase nobody can read end-to-end is a liability.
2. **Forced Choice Between Single-Vendor Lock-In and Ungoverned Routers**  
   First-party IDE harnesses naturally prioritize their own models (e.g., Gemini + Claude only), making it awkward to mix in rival frontier models or your own local 100B GPU engine (`LeanSonic`, `llama.cpp`, `vLLM`, etc.). Conversely, raw proxy routers offer zero protection against secret leakage or runaway spend.
3. **Fragmented Devices & Scattered API Keys**  
   Copying vendor API keys onto laptops, phones, and wearables multiplies leak risk and still leaves you without a single trusted hub to command your home GPUs and repositories while away from your desk.
4. **"Prompt Wishes" vs. Approval Fatigue**  
   Telling an LLM *"please don't touch production"* fails under prompt injection, while popping confirmation dialogs on every local file edit trains humans to click "Approve" blindly.

**`LeanRein` solves these four problems with a tiny pure-Go single binary whose boundaries are enforced by formal proofs and database constraints.**

---

## 2. Core Responsibilities (What the Core Does — and Refuses to Do)

Inner agent loops ("call model → run tool → repeat") are rapidly commoditizing. `LeanRein` therefore keeps its loop modular and dedicates its core strictly to **the outer rein — containment, secrets, budgets, cross-model review, and auditability**:

| What the `LeanRein` Core Owns (The Five Reins) | What the Core Refuses to Bundle (Non-Goals) |
| :--- | :--- |
| **① Containment**: Blocks direct subprocess network access and secret reads via OS sandboxes and built-in Egress / Git proxies | Heavy desktop GUI runtimes (no Electron, Tauri, or Node/Python runtime) |
| **② Zero-Secret Edge Access**: Keeps all vendor API keys on the hub; paired phones/wearables hold only their own device signing key | Third-party vendor LLM SDKs (**`0` external LLM SDK dependencies**) |
| **③ Hard Budget & Quota Caps**: Enforces 6-tier budgets (including unsettled parallel reservations) and auto-evacuates at 95% subscription quota | Prompt-only safety rules that can be bypassed by prompt injection |
| **④ Zero Approval Fatigue + Instant Rewind**: Auto-allows edits inside isolated git worktrees with 1-step tree rewind, reserving WebAuthn / FaceID biometric challenges for merges, releases, and core config edits | Lock-in to any single model vendor, cloud host, or proprietary protocol |
| **⑤ Cross-Family Blind Review**: Runs independent blind reviews across distinct model families (e.g., GPT + Grok + local GPU) to catch single-model blind spots | Silent background plugin auto-updates (every binary/skill is SHA-256 pinned and quarantined) |

---

## 3. Strict Separation Between Core and UI Surfaces

`LeanRein` cleanly separates its **headless pure-Go control core** from **every user interface**. All surfaces talk to the core exclusively over the frozen REST/SSE API (`/api/v1/*`) or standard MCP (`leanrein mcp-serve`).

```text
  [Mobile / Web PWA]     [CLI / SSH]     [Existing IDEs (Antigravity / Claude Code)]     [Biometric Phone / Wearable]
          │                   │                               │                                       │
          └───────────────────┴───────────────┬───────────────┴───────────────────────────────────────┘
                                              ▼  Single Frozen REST / SSE API (/api/v1/*) & MCP Contract
                   ┌────────────────────────────────────────────────────────────┐
                   │        LeanRein Core (Pure-Go Static Binary <= 30 MiB)     │
                   │  - 3 native HTTP wire dialects for cloud APIs + local GPUs │
                   │  - OS sandbox / Egress & Git proxies / 6-tier budget       │
                   │  - 23 Lean 4 theorems + SQLite ledger (48 triggers)        │
                   └────────────────────────────────────────────────────────────┘
```

- **Carry One Device, Control Everything**: Connect from a phone or wearable without storing a single vendor API key on the device. If lost, revoking that device on the hub cuts access immediately with zero leaked credentials.
- **Keep Your Favorite IDE, Unlock Every Model Safely**: Register `LeanRein` as an MCP server inside Antigravity, Claude Code, or VS Code to consult Grok, GPT, OpenRouter (200+ models), or your home 100B GPU under the exact same egress, secret-exclusion, and budget rules.

---

## 4. Smallness as a Feature (Hard Size & Dependency Budgets)

Smallness is enforced mechanically in CI (Gate 2) so the codebase stays human-auditable:

- **Human audit budget** covers handwritten Go, SQLite DDL and embedded web assets. CI caps the total at 15,000 lines and each review unit at 2,000 lines. [Scope and evidence](doc/Audit.md)
- **External LLM SDKs**: **`0`** (~1,000 LOC over Go stdlib `net/http` implements `openai_compat`, `anthropic_messages`, and `google_genai`)
- **Single Static Binary**: **`<= 30 MiB`** across all 5 Tier-1 targets (macOS, Windows, Linux; cold start `<= 50 ms`)
- **Decoupled Web / Mobile PWA**: **`<= 3,000` LOC and `<= 200 KB`**

---

## 5. Go Repository Layout & History (`v1.19.0` / Frozen Spec `v0.9.5`)

### Upgrading the Go implementation from source (#204–#210)

Stop the host and back up its state directory before upgrading. On first open, the server migrates recognized databases. Legacy merge rows lack approval IDs, so migration retires all existing approvals matching a recorded merge. Request a fresh approval to merge again. For rollback, restore the pre-upgrade backup together with the previous binary.

After cancellation, reservations without a verified link to a cancelled pre-dispatch effect remain outstanding. The host must settle actual inference costs and explicitly refund only requests known to be unsent. The sandbox refuses direct execution in a worktree containing hard links. The API omits those files from its temporary copy.

### v1.19.0 · Operator CLI and GUI for the single-project embedding API

See the [CLI and GUI design contract](doc/AgentHarness2026.md) introduced in v1.17.1.

Use the [server-side integration guide](doc/Embedding.md) for public API contracts, retries and approval boundaries.

| Phase | Scope | Status |
| :--- | :--- | :---: |
| **Phase 0** | Frozen architecture (`v0.9.5` SSOT), **23 machine-checked Lean 4 theorems (`0 sorry`)**, Lean-generated 22-key default config + **516-vector Lean-to-Go oracle JSON**, **standalone SQLite schema (51 + 2 FTS tables, 48 triggers) with 51 adversarial tests**, and synchronized EN/JA docs | **Done (`v0.9.5`)** |
| **Phase 1–2** | **Pure-Go runtime core (`0` external LLM SDKs, `~13 MiB` across all 5 OS/Arch targets, `~7 ms` cold start)**: 3 native `net/http` wire dialects, `Jev` logprob router, Cross-Family Blind Review, WebAuthn/Ed25519/ECDSA P-256 1-time challenge approvals, point-in-time session forks, watermark SSE, `LINE#HASH` atomic edits, `/rewind` snapshots, MIOU/skill/memory quarantine, Antigravity Plugin, and **23-theorem Lean-driven HTTP `/api/v1/*` boundary suite** | **Done (`v1.0.0`)** |
| **Phase 3 (`v1.2.0`)** | **22-issue core harness & audit upgrade (`#28`–`#49`)**: 26 Lean 4 theorems, 3-dialect tool-calling & SQLite-persisted resumable loop, atomic unknown-outcome ledger & persistent `Idempotency-Key`, IFC taint propagation & fork inheritance, `tool_overflow` spill & DB-fact compaction, confined `hash-read`/`search`, `mcp_tool_pins` rug-pull guard, `run_spans` `/trace`, and 70-op zero-drift Gate 5B E2E | **Released (`v1.2.0`)** |
| **Phase 4–5** | Ultra-low-latency WebRTC voice tuning (Phase 4) and optional Cloudflare edge gateway (Phase 5) | Extension |

### Directory Map (Verified Phase 0–3 Artifacts)
```text
.
├── README.md / README.ja.md          # Plain-language overview & status (English / Japanese)
├── ARCHITECTURE.en.{md,html}         # Full technical specification v0.9.5 (English MD / standalone HTML)
├── ARCHITECTURE.{md,html}            # Full technical specification v0.9.5 (Japanese MD / standalone HTML)
├── cmd/leanrein/ & assets.go         # Pure-Go single-binary CLI, HTTP API server & embedded SQL/JSON/PWA SSOT
├── internal/                         # api (42 endpoints + 23-theorem & Red-Team suites), automation (Gate-0 SCM
│                                     # & 5-asset Auto-Yank), capability, config, mcp, principal, profile, router,
│                                     # run, session, store (ABBA verified), tools (HashEdit, Seatbelt, EgressProxy)
├── web/                              # Decoupled zero-secret Web/Mobile PWA (WebCrypto P-256, <= 3,000 LOC / 200 KB)
├── spec/                             # Lean 4.36.0 formal proofs (7 modules, 23 theorems) & JSON config emitter
├── db/schema.sql                     # Canonical SQLite 3 DDL (51 regular tables + 2 trigram FTS5 + 48 triggers)
├── config/default.leanrein.json      # 22 self-documented config leaves generated directly from Lean SSOT
├── ci/ & tests/                      # Protected paths (trust_core.paths), axiom audit & 45 adversarial DB tests
├── examples/                         # co-located-apple-silicon/ (128GB Mac LLMs) & antigravity-plugin/ bundle
└── scripts/                          # check_all_gates.sh, check_go_gates.sh, secret_store.sh, local_llms.sh
```

### Connect to Antigravity / Claude Code as an MCP Server (`mcp_config.json`)
```json
{
  "mcpServers": {
    "leanrein": {
      "command": "/path/to/leanrein",
      "args": ["mcp-serve", "--project", "default"],
      "env": {
        "LEANREIN_DB_PATH": "/path/to/leanrein/hub.db",
        "NO_PROXY": "127.0.0.1,localhost"
      }
    }
  }
}
```

To use `collect_run_result` over stdio, add `"--principal", "<member-id>"` to the launch arguments. Pass the same active project member as `principal_id` in the tool call. Over HTTP, the ID must match the authenticated user. Omission never grants owner access.

For SSE replay, pass `Last-Event-ID` or `after_event_id` as a nonnegative decimal integer. If both are present they must agree. Empty, repeated, conflicting or out-of-range cursors return HTTP 400.

### Verify Everything Locally (Formal Proofs, SQLite Triggers & 5-Target Go Builds)
```bash
bash scripts/check_all_gates.sh && bash scripts/check_go_gates.sh
```

---

## 6. README Authoring & Maintenance Policy

To keep `README.md` and `README.ja.md` clear, honest, and bloat-free as implementation progresses, Gate 2 in `scripts/check_all_gates.sh` enforces these rules on every change:

1. **Plain-Language Front Door (`<= 220` Lines)**: Keep the README understandable in 3 minutes. Never paste raw SQL schema/trigger blocks, full JSON dumps, or exhaustive table column lists here — link to [ARCHITECTURE.en.md](./ARCHITECTURE.en.md), [doc/LeanRein_CoreAPI_Reference.md](./doc/LeanRein_CoreAPI_Reference.md), [db/schema.sql](./db/schema.sql), and [config/default.leanrein.json](./config/default.leanrein.json) instead.
2. **Fixed 6-Section Structure**: Preserve the six top-level sections: ① Why build a new harness, ② Core responsibilities & non-goals, ③ Core vs. UI separation, ④ Hard LOC/dependency/binary budgets, ⑤ Honest current version & phase status (completed vs. upcoming), and ⑥ This maintenance policy.
3. **Strict EN / JA Top-Page Synchronization**: [README.md](./README.md) and [README.ja.md](./README.ja.md) must always match in section count, cross-links, and current version tag (`v0.9.5`). Updating only one language fails CI.
