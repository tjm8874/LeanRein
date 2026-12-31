<!-- AUTO-GENERATED FROM SOURCE BY scripts/gen_core_api_reference.py — DO NOT EDIT MANUALLY -->
# LeanRein Core API Reference (`v1.19.0`)

> **Single Source of Truth (Auto-Generated)**: This document is deterministically generated from the live Go AST (`internal/api/*.go`, `internal/mcp/broker.go`, `cmd/leanrein/main.go`), `api/openapi.v1.yaml`, `config/default.leanrein.json`, `db/schema.sql`, and `spec/LeanRein.lean`.
> - **Regenerate**: `python3 scripts/gen_core_api_reference.py`
> - **CI Zero-Drift Check**: `python3 scripts/gen_core_api_reference.py --check`

## Surface Summary

| Dimension | Verified Count / Value | Authoritative Source |
| --- | --- | --- |
| Product & Release Version | `LeanRein v1.19.0` (Schema `v0.9.5`) | `cmd/leanrein/main.go`, `internal/api/server.go`, `api/openapi.v1.yaml` |
| Public HTTP REST / SSE / MCP Operations | **72 operations** across **68 paths** | `internal/api/*.go` <-> `api/openapi.v1.yaml` |
| Governed MCP Tools (Stdio & Streamable HTTP) | **6 tools** (Toolset A + Toolset B) | `internal/mcp/broker.go` |
| CLI Subcommands | **14 subcommands** | `cmd/leanrein/main.go` |
| SQLite Relational Kernel | **52 regular + 2 FTS5 virtual tables** (**70 triggers**) | `db/schema.sql` |
| Formal Verification Catalog | **264 Lean 4 theorems** (`0 sorry`, `0` unapproved axioms) | `spec/LeanRein.lean` |

---

## 1. Transport, Authentication, DNS-Rebinding & Browser CSRF Contract

All `/api/v1/*` and `/api/v1/mcp` endpoints are wrapped by `Server.securityAndOriginGuard` (`internal/api/server.go`) and enforce four mandatory boundary invariants:

1. **Default Loopback Bind & Payload Cap**: Listens on `127.0.0.1:8420` by default (`server.bind_addr`). JSON request bodies are bounded to **1 MiB** (`io.LimitReader(r.Body, 1<<20)`).
2. **Mandatory Bearer / Session Authentication (`401 Unauthorized`)**:
   - **Admin API Token (`admin_token`)**: Created automatically on `leanrein serve` startup with `0600` permissions at `$XDG_STATE_HOME/leanrein/<project>/api.token` (or OS user config dir) outside the workspace. Presented via `Authorization: Bearer <token>` (constant-time compared via `crypto/subtle.ConstantTimeCompare`). Required for privileged bootstrap endpoints (`POST /api/v1/auth/session` and `POST /api/v1/devices/enroll`).
   - **Short-Lived Browser Session Token (`session_token`, prefix `lrs_`)**: Minted via `POST /api/v1/auth/session` (default TTL `3600s`, max `86400s`). Presented via `Authorization: Bearer lrs_...` or `X-LeanRein-Session: lrs_...`.
3. **Strict Host Allowlist — DNS-Rebinding Defense (`403 Forbidden`)**: Requests whose `Host` header is not `127.0.0.1`, `localhost`, `[::1]`, or the explicitly configured unicast `server.bind_addr` host are rejected with `403 Forbidden` **even when `Origin` matches `Host` and a valid token is supplied**.
4. **Same-Origin & Fetch-Metadata CSRF Defense (`403 Forbidden`)**:
   - Under `allowed_origins = "same-origin"`, any non-empty `Origin` header must match `http://<Host>` or `https://<Host>`.
   - Any non-`GET` request with `Sec-Fetch-Site: cross-site` is rejected (`403`).
   - Any non-`GET`/`HEAD` state mutation authenticated with a browser `session_token` **must** supply an allowed `Origin` header (`403` when `Origin` is omitted).
5. **Hardened Response Headers**: Every response emits `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Cross-Origin-Resource-Policy: same-origin`, and `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`.

---

## 2. Closed Enums & Deterministic Risk Scoring Lattice

All enum parsers fail closed (`400 Bad Request` at the HTTP boundary; maximum taint/risk floor internally) on unknown or wrong-case values (`LeanRein.ApprovalAcl`).

| Enum Type | Closed Wire Values |
| --- | --- |
| Action Scope (`action_scope`) | `tool_call`, `channel_forward`, `peer_egress`, `scm_issue`, `scm_push`, `scm_pr`, `scm_merge`, `scm_release`, `trust_core_override`, `memory_quarantine` |
| Side-Effect Class (`side_effect_class`) | `read`, `write_local`, `write_external`, `destructive` |
| Monotonic Taint Lattice (`taint_class`, `none < repo_pinned < external`) | `none`, `repo_pinned`, `external` |
| Axis-1 Inference Egress (`inference_egress`) | `loopback_only`, `trusted_lan_only`, `cloud_allowed` |
| Axis-2 Channel/Connector Egress (`channel_connector_egress`) | `none`, `allowlisted`, `standard` |
| Terminating Agent Loop Stop Reason (`stop_reason`) | `running`, `completed`, `max_turns`, `max_tool_calls`, `budget_exhausted`, `max_collab_hops_reached`, `loop_detected`, `waiting_approval`, `paused_takeover` |

### Cryptographic Assurance Tiers (`risk_score_bps` in `[0, 10000]`)

| Risk Score Range | Policy Tier | Required Proof / Assurance | Max Idle Expiry |
| --- | --- | --- | --- |
| `0 .. 2499 bps` | Low Risk (`auto_allow: true`) | Read-only or `write_local` confined to an isolated worktree on non-secret targets | `900s` (15 min) |
| `2500 .. 7499 bps` | Medium Risk | Active `session_token` (`use_session_token: true`) or paired Ed25519 / ECDSA P-256 low-S `device_key` challenge signature | `900s` (15 min) |
| `7500 .. 10000 bps` | High / Critical Risk (`requires_biometric: true`) | Hardware WebAuthn assertion (`UP=1`, `UV=1`, strict monotonic `signCount`, `rpIdHash`, `origin`) from a `biometric_capable` device; `>= 9500 bps` (`trust_core_override`) additionally requires `visual_diff_capable` + `displayed_diff_sha256 == summary_sha256` | `300s` (5 min) |

---

## 3. HTTP REST & SSE API v1 Reference (72 Operations)

### 3.0 Endpoint Index

| Method | Path | Operation ID | Auth Tier | 2xx | Handler Source |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/api/v1/health` | `getHealth` | `admin` / `session` | `200` | `internal/api/server.go:198` |
| `POST` | `/api/v1/auth/session` | `issueSessionToken` | `admin_token` | `201` | `internal/api/server.go:177` |
| `GET` | `/api/v1/status` | `getStatus` | `admin` / `session` | `200` | `internal/api/server.go:222` |
| `GET` | `/api/v1/config` | `getConfig` | `admin` / `session` | `200` | `internal/api/server.go:263` |
| `POST` | `/api/v1/config/effective` | `resolveEffectiveConfig` | `admin` / `session` | `200` | `internal/api/server.go:288` |
| `GET` | `/api/v1/usage` | `getUsage` | `admin` / `session` | `200` | `internal/api/server.go:353` |
| `POST` | `/api/v1/quota-windows` | `upsertQuotaWindow` | `admin` / `session` | `200` | `internal/api/server.go:319` |
| `POST` | `/api/v1/budget/reserve` | `reserveBudget` | `admin` / `session` | `200` | `internal/api/server.go:389` |
| `POST` | `/api/v1/budget/settle` | `settleBudget` | `admin` / `session` | `200` | `internal/api/server.go:422` |
| `GET` | `/api/v1/devices` | `listDevices` | `admin` / `session` | `200` | `internal/api/devices.go:42` |
| `POST` | `/api/v1/devices` | `pairDevice` | `admin` / `session` | `201` | `internal/api/devices.go:73` |
| `POST` | `/api/v1/devices/enroll` | `issueEnrollmentCode` | `admin_token` | `201` | `internal/api/devices.go:12` |
| `DELETE` | `/api/v1/devices/{device_id}` | `revokeDevice` | `admin_token` | `200` | `internal/api/devices.go:138` |
| `POST` | `/api/v1/risk/evaluate` | `evaluateRisk` | `admin` / `session` | `200` | `internal/api/devices_approvals.go:32` |
| `GET` | `/api/v1/approvals` | `listApprovals` | `admin` / `session` | `200` | `internal/api/devices_approvals.go:74` |
| `POST` | `/api/v1/approvals` | `createApproval` | `admin` / `session` | `201` | `internal/api/devices_approvals.go:108` |
| `POST` | `/api/v1/approvals/{approval_id}/challenge` | `issueApprovalChallenge` | `admin` / `session` | `201` | `internal/api/devices_approvals.go:210` |
| `POST` | `/api/v1/approvals/{approval_id}` | `decideApproval` | `admin` / `session` | `200` | `internal/api/devices_approvals.go:278` |
| `POST` | `/api/v1/approvals/delegated` | `delegatedApproval` | `admin` / `session` | `200`, `201` | `internal/api/devices_approvals.go:367` |
| `GET` | `/api/v1/artifacts/{artifact_id}` | `getToolOverflow` | `admin` / `session` | `200` | `internal/api/sessions_runs.go:44` |
| `GET` | `/api/v1/sessions` | `listSessions` | `admin` / `session` | `200` | `internal/api/server.go:454` |
| `POST` | `/api/v1/sessions/{session_id}/events` | `appendSessionEvent` | `admin` / `session` | `201` | `internal/api/sessions_runs.go:59` |
| `GET` | `/api/v1/sessions/{session_id}/events` | `getSessionEvents` | `admin` / `session` | `200` | `internal/api/sessions_runs.go:80` |
| `POST` | `/api/v1/sessions/{session_id}/fork` | `forkSession` | `admin` / `session` | `201` | `internal/api/sessions_runs.go:91` |
| `GET` | `/api/v1/sessions/{session_id}/stream` | `streamSessionSSE` | `admin` / `session` | `200` | `internal/api/session_stream.go:27` |
| `POST` | `/api/v1/sessions/{session_id}/compact` | `compactSession` | `admin` / `session` | `200` | `internal/api/v120_routes.go:312` |
| `DELETE` | `/api/v1/events/{event_id}` | `deleteEventTombstone` | `admin` / `session` | `200` | `internal/api/sessions_runs.go:119` |
| `POST` | `/api/v1/topics/share` | `createTopicShare` | `admin` / `session` | `201` | `internal/api/sessions_runs.go:132` |
| `GET` | `/api/v1/topics/share/{share_id}` | `getTopicShare` | `admin` / `session` | `200` | `internal/api/sessions_runs.go:162` |
| `PATCH` | `/api/v1/topics/share-items/{item_id}` | `mutateShareItem` | `admin` / `session` | `200` | `internal/api/sessions_runs.go:172` |
| `GET` | `/api/v1/search` | `searchTrigram` | `admin` / `session` | `200` | `internal/api/sessions_runs.go:196` |
| `POST` | `/api/v1/sessions/{session_id}/runs` | `createRun` | `admin` / `session` | `200`, `202` | `internal/api/sessions_runs.go:210` |
| `GET` | `/api/v1/runs/{run_id}` | `getRun` | `admin` / `session` | `200` | `internal/api/sessions_runs.go:305` |
| `POST` | `/api/v1/runs/{run_id}/taint` | `escalateRunTaint` | `admin` / `session` | `200` | `internal/api/sessions_runs.go:325` |
| `POST` | `/api/v1/runs/{run_id}/takeover` | `takeoverRun` | `admin` / `session` | `200` | `internal/api/sessions_runs.go:363` |
| `POST` | `/api/v1/runs/{run_id}/return-control` | `returnRunControl` | `admin` / `session` | `200` | `internal/api/sessions_runs.go:367` |
| `POST` | `/api/v1/runs/{run_id}/step` | `stepRunTransition` | `admin` / `session` | `200` | `internal/api/sessions_runs.go:381` |
| `POST` | `/api/v1/runs/{run_id}/cancel` | `cancelRun` | `admin` / `session` | `200` | `internal/api/v120_routes.go:41` |
| `GET` | `/api/v1/runs/{run_id}/trace` | `getRunTrace` | `admin` / `session` | `200` | `internal/api/v120_routes.go:286` |
| `POST` | `/api/v1/runs/{run_id}/snapshots` | `recordStepSnapshot` | `admin` / `session` | `201` | `internal/api/sessions_runs.go:409` |
| `POST` | `/api/v1/runs/{run_id}/rewind` | `rewindRunToStep` | `admin` / `session` | `200` | `internal/api/sessions_runs.go:425` |
| `POST` | `/api/v1/tools/hash-edit` | `applyHashEdit` | `admin` / `session` | `200` | `internal/api/sessions_runs.go:451` |
| `POST` | `/api/v1/tools/hash-read` | `readHashRange` | `admin` / `session` | `200` | `internal/api/v120_routes.go:322` |
| `POST` | `/api/v1/tools/search` | `searchWorkspaceConfined` | `admin` / `session` | `200` | `internal/api/v120_routes.go:356` |
| `POST` | `/api/v1/mcp/verify-pins` | `verifyMCPToolPins` | `admin` / `session` | `200` | `internal/api/v120_routes.go:373` |
| `PUT` | `/api/v1/projects/{project_id}/egress` | `updateProjectEgress` | `admin` / `session` | `200` | `internal/api/egress_outbox.go:24` |
| `POST` | `/api/v1/peer-connectors` | `createPeerConnector` | `admin` / `session` | `201` | `internal/api/egress_outbox.go:66` |
| `POST` | `/api/v1/sessions/{session_id}/members` | `addSpaceMember` | `admin` / `session` | `201` | `internal/api/egress_outbox.go:144` |
| `PATCH` | `/api/v1/sessions/{session_id}/members/{principal_id}/consent` | `updateMemberConsent` | `admin` / `session` | `200` | `internal/api/egress_outbox.go:191` |
| `POST` | `/api/v1/outbox/peer-dispatch` | `preparePeerDispatch` | `admin` / `session` | `201` | `internal/api/egress_outbox.go:215` |
| `POST` | `/api/v1/outbox/{effect_id}/claim` | `claimOutboxLease` | `admin` / `session` | `200` | `internal/api/egress_outbox.go:261` |
| `GET` | `/api/v1/outbox/{effect_id}` | `getOutboxEffect` | `admin` / `session` | `200` | `internal/api/egress_outbox.go:293` |
| `POST` | `/api/v1/chains` | `createCollabChain` | `admin` / `session` | `201` | `internal/api/collab_release.go:33` |
| `POST` | `/api/v1/chains/{chain_id}/advance` | `advanceChainHop` | `admin` / `session` | `200` | `internal/api/collab_release.go:83` |
| `POST` | `/api/v1/collab/rounds` | `createCollabRound` | `admin` / `session` | `201` | `internal/api/collab_release.go:139` |
| `PATCH` | `/api/v1/collab/rounds/{chain_id}/{round_no}` | `mutateCollabRound` | `admin` / `session` | — | `internal/api/collab_release.go:173` |
| `POST` | `/api/v1/collab/verdicts` | `submitReviewVerdict` | `admin` / `session` | `201` | `internal/api/collab_release.go:188` |
| `GET` | `/api/v1/collab/rounds/{chain_id}/{round_no}/quorum` | `evaluateRoundQuorum` | `admin` / `session` | `200` | `internal/api/collab_release.go:225` |
| `POST` | `/api/v1/releases` | `createReleaseLedger` | `admin` / `session` | `201` | `internal/api/collab_release.go:286` |
| `POST` | `/api/v1/releases/{release_id}/receipts` | `addReleaseAssetReceipt` | `admin` / `session` | `201` | `internal/api/collab_release.go:313` |
| `PATCH` | `/api/v1/releases/{release_id}/receipts` | `mutateReleaseAssetReceipt` | `admin` / `session` | — | `internal/api/collab_release.go:343` |
| `POST` | `/api/v1/releases/{release_id}/publish` | `publishRelease` | `admin` / `session` | `200` | `internal/api/collab_release.go:360` |
| `POST` | `/api/v1/releases/{release_id}/rechecks` | `recordReleaseRecheck` | `admin` / `session` | `201` | `internal/api/collab_release.go:384` |
| `GET` | `/api/v1/releases/{release_id}` | `getRelease` | `admin` / `session` | `200` | `internal/api/collab_release.go:413` |
| `POST` | `/api/v1/sandbox/exec` | `execSandboxed` | `admin` / `session` | `200` | `internal/api/phase3_routes.go:104` |
| `GET` | `/api/v1/egress/suggest` | `suggestEgressDomains` | `admin` / `session` | `200` | `internal/api/phase3_routes.go:175` |
| `POST` | `/api/v1/scm/validate` | `validateSCMAction` | `admin` / `session` | `201` | `internal/api/phase3_routes.go:183` |
| `POST` | `/api/v1/merge-queue` | `enqueueMerge` | `admin` / `session` | `201` | `internal/api/phase3_routes.go:208` |
| `POST` | `/api/v1/merge-queue/complete` | `completeMerge` | `admin` / `session` | `200` | `internal/api/phase3_routes.go:226` |
| `POST` | `/api/v1/memory/write` | `writeGovernedMemory` | `admin` / `session` | `200` | `internal/api/phase3_routes.go:243` |
| `POST` | `/api/v1/skills/quarantine` | `quarantineSkill` | `admin` / `session` | `201` | `internal/api/phase3_routes.go:270` |
| `POST` | `/api/v1/mcp` | `mcpStreamableHTTP` | `admin` / `session` | `200` | `internal/api/server.go:118` |

### 3.1 Health, Authentication, Configuration & 6-Tier Budget Ledger

Core lifecycle, 0600 admin/session token authentication, 22-leaf Self-Documented JSON configuration projection, and 6-tier micro-USD reservations.

#### `GET /api/v1/health` (`getHealth`)

- **Summary**: Verify SQLite table counts and trigger SHA-256 definition digest
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleHealth` (`internal/api/server.go:198`)
- **HTTP Status Codes**: `200` (Kernel healthy), `401`, `403`, `500` (Schema or trigger drift detected)
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `status`, `product`, `version`, `schema_version`, `regular_tables`, `total_tables`, `triggers`, `trigger_digest_sha256`

#### `POST /api/v1/auth/session` (`issueSessionToken`)

- **Summary**: Mint short-lived browser session_token using owner admin API token
- **Auth**: Owner `admin_token` only (`403` on browser `session_token`)
- **Go Handler**: `handleIssueSession` (`internal/api/server.go:177`)
- **HTTP Status Codes**: `201` (Session token minted), `401`, `403` (Admin token required)
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `session_token`, `principal_id`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `principal_id` | `string` | accepted | Go field `PrincipalID` |
| `ttl_sec` | `int64` | accepted | Go field `TTLSec` |

#### `GET /api/v1/status` (`getStatus`)

- **Summary**: Inspect runtime version, local LLM reachability, and recent egress audit
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleStatus` (`internal/api/server.go:222`)
- **HTTP Status Codes**: `200` (Runtime status), `401`, `403`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `product`, `version`, `schema_version`, `project_id`, `state`, `egress_denied_recent`
- **Additional / Conditional `2xx` JSON Keys**: `last_heartbeat_at`, `exec_location`, `continues_if_laptop_closed`, `local_decision_8081_ready`, `local_worker_8082_ready`, `openrouter_key_configured`, `tools_dropped`, `instruction_files`, `model_regression_suspected`, `stale_runs_count`

#### `GET /api/v1/config` (`getConfig`)

- **Summary**: Return 22-leaf Self-Documented JSON configuration and Owner Ceiling
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleGetConfig` (`internal/api/server.go:263`)
- **HTTP Status Codes**: `200` (Configuration payload), `401`, `403`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `leaf_count`, `owner_ceiling`, `config`

#### `POST /api/v1/config/effective` (`resolveEffectiveConfig`)

- **Summary**: Project requested security posture onto Owner Ceiling lattice
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleResolveEffectiveConfig` (`internal/api/server.go:288`)
- **HTTP Status Codes**: `200` (Projected posture), `400`, `401`, `403`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `ceiling`, `requested`, `effective`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `ceiling` | `*config.EffectiveSecurity` | optional (`omitempty`) | Go field `Ceiling` |
| `ceiling.inference_egress` | `InferenceEgress` | accepted | Go field `InferenceEgress` |
| `ceiling.channel_connector_egress` | `ChannelEgress` | accepted | Go field `ChannelEgress` |
| `ceiling.daily_cloud_budget_micro_usd` | `int64` | accepted | Go field `DailyBudgetMicroUSD` |
| `requested` | `config.EffectiveSecurity` | accepted | Go field `Requested` |
| `requested.inference_egress` | `InferenceEgress` | accepted | Go field `InferenceEgress` |
| `requested.channel_connector_egress` | `ChannelEgress` | accepted | Go field `ChannelEgress` |
| `requested.daily_cloud_budget_micro_usd` | `int64` | accepted | Go field `DailyBudgetMicroUSD` |

#### `GET /api/v1/usage` (`getUsage`)

- **Summary**: Report settled + reserved micro-USD spend, quota windows, and prefix breakdown
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleUsage` (`internal/api/server.go:353`)
- **HTTP Status Codes**: `200` (Usage report), `401`, `403`, `500`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `project_id`, `daily_cap_micro_usd`, `remaining_micro_usd`, `usage_report`
- **Additional / Conditional `2xx` JSON Keys**: `plan_quota_windows`, `prompt_prefix_breakdown`, `prompt_approx_tokens`

#### `POST /api/v1/quota-windows` (`upsertQuotaWindow`)

- **Summary**: Record subscription quota window utilization and evaluate 80%/95% evacuation
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleUpsertQuotaWindow` (`internal/api/server.go:319`)
- **HTTP Status Codes**: `200` (Quota window updated), `400`, `401`, `403`, `409`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `connector_id`, `window_kind`, `used_bps`, `action`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `connector_id` | `string` | accepted | Go field `ConnectorID` |
| `window_kind` | `string` | accepted | Go field `WindowKind` |
| `used_bps` | `int` | accepted | Go field `UsedBps` |
| `source` | `string` | accepted | Go field `Source` |

#### `POST /api/v1/budget/reserve` (`reserveBudget`)

- **Summary**: Pre-reserve micro-USD across all 6 budget tiers using server-authoritative ceilings
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleBudgetReserve` (`internal/api/server.go:389`)
- **HTTP Status Codes**: `200` (Budget reserved), `400`, `401`, `402` (Budget ceiling exceeded), `403`, `409`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `reservation_id`, `status`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `ReservationID` | `string` | accepted | Go field `ReservationID` |
| `ProjectID` | `string` | accepted | Go field `ProjectID` |
| `RunID` | `string` | accepted | Go field `RunID` |
| `ChainID` | `string` | accepted | Go field `ChainID` |
| `AutomationID` | `string` | accepted | Go field `AutomationID` |
| `PrincipalID` | `string` | accepted | Go field `PrincipalID` |
| `EndpointID` | `string` | accepted | Go field `EndpointID` |
| `Model` | `string` | accepted | Go field `Model` |
| `ReserveMicroUSD` | `int64` | accepted | Go field `ReserveMicroUSD` |
| `Caps` | `SixTierCaps` | accepted | Go field `Caps` |
| `Caps.OwnerDailyMicroUSD` | `int64` | accepted | Go field `OwnerDailyMicroUSD` |
| `Caps.ProjectDailyMicroUSD` | `int64` | accepted | Go field `ProjectDailyMicroUSD` |
| `Caps.AutomationPerFireMicroUSD` | `int64` | accepted | Go field `AutomationPerFireMicroUSD` |
| `Caps.ChainMaxMicroUSD` | `int64` | accepted | Go field `ChainMaxMicroUSD` |
| `Caps.RunMaxMicroUSD` | `int64` | accepted | Go field `RunMaxMicroUSD` |
| `Caps.StepMaxMicroUSD` | `int64` | accepted | Go field `StepMaxMicroUSD` |
| `ServerOwnerCap` | `int64` | accepted | Go field `ServerOwnerCap` |
| `ServerStepCap` | `int64` | accepted | Go field `ServerStepCap` |
| `AccountingDayUTC` | `string` | accepted | Go field `AccountingDayUTC` |

#### `POST /api/v1/budget/settle` (`settleBudget`)

- **Summary**: Settle or refund a 6-tier budget reservation
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleBudgetSettle` (`internal/api/server.go:422`)
- **HTTP Status Codes**: `200` (Reservation settled), `400`, `401`, `403`, `409`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `reservation_id`, `status`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `reservation_id` | `string` | accepted | Go field `ReservationID` |
| `actual_micro_usd` | `int64` | accepted | Go field `ActualMicroUSD` |
| `input_tokens` | `int64` | accepted | Go field `InputTokens` |
| `output_tokens` | `int64` | accepted | Go field `OutputTokens` |
| `latency_ms` | `int64` | accepted | Go field `LatencyMS` |
| `refund` | `bool` | accepted | Go field `Refund` |


### 3.2 Device Enrollment, Deterministic Risk Lattice & Cryptographic Approvals

1-time CLI device enrollment, Ed25519 / ECDSA P-256 low-S / WebAuthn UV=1 device pairing, closed-enum risk evaluation, and challenge-response approvals.

#### `GET /api/v1/devices` (`listDevices`)

- **Summary**: List paired WebAuthn/Ed25519/P-256 signing devices
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleListDevices` (`internal/api/devices.go:42`)
- **HTTP Status Codes**: `200` (Device list), `401`, `403`, `500`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `devices`

#### `POST /api/v1/devices` (`pairDevice`)

- **Summary**: Pair a new signing device via 1-time CLI enrollment_code or admin token
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handlePairDevice` (`internal/api/devices.go:73`)
- **HTTP Status Codes**: `201` (Device paired), `400`, `401`, `403` (Missing or invalid enrollment code), `409`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `device_id`, `status`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `enrollment_code` | `string` | optional (`omitempty`) | Go field `EnrollmentCode` |
| `device_id` | `string` | accepted | Go field `DeviceID` |
| `principal_id` | `string` | accepted | Go field `PrincipalID` |
| `device_kind` | `string` | accepted | Go field `DeviceKind` |
| `device_label` | `string` | accepted | Go field `DeviceLabel` |
| `public_key_pem` | `string` | accepted | Go field `PublicKeyPEM` |
| `biometric_capable` | `bool` | accepted | Go field `BiometricCapable` |
| `visual_diff_capable` | `bool` | accepted | Go field `VisualDiffCapable` |

#### `POST /api/v1/devices/enroll` (`issueEnrollmentCode`)

- **Summary**: Mint a 1-time CLI device enrollment code (admin token only)
- **Auth**: Owner `admin_token` only (`403` on browser `session_token`)
- **Go Handler**: `handleIssueEnrollmentCode` (`internal/api/devices.go:12`)
- **HTTP Status Codes**: `201` (Enrollment code minted), `401`, `403` (Admin token required)
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `enrollment_code`, `principal_id`, `biometric_capable`, `visual_diff_capable`
- **Additional / Conditional `2xx` JSON Keys**: `device_kind`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `principal_id` | `string` | accepted | Go field `PrincipalID` |
| `device_kind` | `string` | accepted | Go field `DeviceKind` |
| `biometric_capable` | `bool` | accepted | Go field `BiometricCapable` |
| `visual_diff_capable` | `bool` | accepted | Go field `VisualDiffCapable` |
| `ttl_sec` | `int64` | accepted | Go field `TTLSec` |

#### `DELETE /api/v1/devices/{device_id}` (`revokeDevice`)

- **Summary**: Revoke a paired signing device immediately
- **Auth**: Owner `admin_token` only (`403` on browser `session_token`)
- **Go Handler**: `handleRevokeDevice` (`internal/api/devices.go:138`)
- **Path Parameters**: `device_id`
- **HTTP Status Codes**: `200` (Device revoked), `401`, `403`, `409`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `device_id`, `status`

#### `POST /api/v1/risk/evaluate` (`evaluateRisk`)

- **Summary**: Compute deterministic risk_score_bps from closed Lean-verified enum inputs
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleEvaluateRisk` (`internal/api/devices_approvals.go:32`)
- **HTTP Status Codes**: `200` (Evaluated risk score), `400` (Invalid closed enum input), `401`, `403`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `risk_score_bps`, `auto_allow`, `requires_biometric`, `idle_expiry_sec`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `action_scope` | `principal.ActionScope` | accepted | Go field `ActionScope` |
| `side_effect_class` | `principal.SideEffectClass` | accepted | Go field `SideEffectClass` |
| `taint_class` | `principal.TaintClass` | accepted | Go field `TaintClass` |
| `isolated_worktree` | `bool` | accepted | Go field `IsolatedWorktree` |
| `sensitive_target` | `bool` | accepted | Go field `SensitiveTarget` |

#### `GET /api/v1/approvals` (`listApprovals`)

- **Summary**: List pending and decided approvals for the project
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleListApprovals` (`internal/api/devices_approvals.go:74`)
- **HTTP Status Codes**: `200` (Approvals list), `401`, `403`, `500`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `approvals`

#### `POST /api/v1/approvals` (`createApproval`)

- **Summary**: Create a pending approval with server-authoritative taint/worktree risk floor
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleCreateApproval` (`internal/api/devices_approvals.go:108`)
- **HTTP Status Codes**: `201` (Pending approval created), `400`, `401`, `403`, `404`, `409`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `approval_id`, `risk_score_bps`, `summary_sha256`, `status`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `approval_id` | `string` | accepted | Go field `ApprovalID` |
| `project_id` | `string` | accepted | Go field `ProjectID` |
| `run_id` | `string` | accepted | Go field `RunID` |
| `requested_by` | `string` | accepted | Go field `RequestedBy` |
| `required_role` | `string` | accepted | Go field `RequiredRole` |
| `action_scope` | `principal.ActionScope` | accepted | Go field `ActionScope` |
| `tool_name` | `string` | accepted | Go field `ToolName` |
| `side_effect_class` | `principal.SideEffectClass` | accepted | Go field `SideEffectClass` |
| `taint_source` | `string` | accepted | Go field `TaintSource` |
| `target_resource` | `string` | accepted | Go field `TargetResource` |
| `canonical_args_hash` | `string` | accepted | Go field `CanonicalArgsHash` |
| `command_preview` | `string` | accepted | Go field `CommandPreview` |
| `risk_score_bps` | `*int` | optional (`omitempty`) | Go field `RiskScoreBps` |
| `idle_ttl_sec` | `int64` | optional (`omitempty`) | Go field `IdleTTLOverride` |

#### `POST /api/v1/approvals/{approval_id}/challenge` (`issueApprovalChallenge`)

- **Summary**: Issue a 1-time signing challenge bound to target_approval_id and summary_sha256
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleIssueChallenge` (`internal/api/devices_approvals.go:210`)
- **Path Parameters**: `approval_id`
- **HTTP Status Codes**: `201` (Challenge issued), `400`, `401`, `403`, `409`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `challenge`, `signing_message`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `challenge_id` | `string` | accepted | Go field `ChallengeID` |
| `device_id` | `string` | accepted | Go field `DeviceID` |
| `ttl_sec` | `int64` | accepted | Go field `TTLSec` |

#### `POST /api/v1/approvals/{approval_id}` (`decideApproval`)

- **Summary**: Approve or reject a pending approval with low-S key proof or WebAuthn UV=1 assertion
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleDecideApproval` (`internal/api/devices_approvals.go:278`)
- **Path Parameters**: `approval_id`
- **HTTP Status Codes**: `200` (Decision committed), `400`, `401`, `403`, `409` (Concurrent decision, expired idle window, or assurance violation)
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `approval_id`, `status`
- **Additional / Conditional `2xx` JSON Keys**: `auth_assurance`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `decision` | `string` | accepted | Go field `Decision` |
| `device_id` | `string` | accepted | Go field `DeviceID` |
| `challenge_id` | `string` | accepted | Go field `ChallengeID` |
| `use_session_token` | `bool` | optional (`omitempty`) | Go field `UseSession` |
| `signature_hex` | `string` | optional (`omitempty`) | Go field `SignatureHex` |
| `signature_b64` | `string` | optional (`omitempty`) | Go field `SignatureB64` |
| `webauthn_assertion` | `*object` | optional (`omitempty`) | Go field `WebAuthn` |
| `webauthn_assertion.rp_id` | `string` | accepted | Go field `RPID` |
| `webauthn_assertion.authenticator_data_b64` | `string` | accepted | Go field `AuthenticatorB64` |
| `webauthn_assertion.client_data_json_b64` | `string` | accepted | Go field `ClientDataJSONB64` |
| `webauthn_assertion.attestation_object_b64` | `string` | optional (`omitempty`) | Go field `AttestationObjB64` |
| `webauthn_assertion.signature_hex` | `string` | optional (`omitempty`) | Go field `SignatureHex` |
| `webauthn_assertion.signature_b64` | `string` | optional (`omitempty`) | Go field `SignatureB64` |
| `webauthn_assertion.displayed_diff_sha256` | `string` | optional (`omitempty`) | Go field `DisplayedDiffSHA` |

#### `POST /api/v1/approvals/delegated` (`delegatedApproval`)

- **Summary**: Evaluate persistent owner_playbooks or pre-approved merge_policies
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleDelegatedApproval` (`internal/api/devices_approvals.go:367`)
- **HTTP Status Codes**: `200` (Playbook allowed), `201` (Delegated approval created), `400`, `401`, `403`, `409` (Blocked by external taint or scope)
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `allowed`
- **Additional / Conditional `2xx` JSON Keys**: `taint_class`, `requires_biometric`, `status`, `approval_id`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `mode` | `string` | accepted | Go field `Mode` |
| `playbook_id` | `string` | optional (`omitempty`) | Go field `PlaybookID` |
| `action_scope` | `principal.ActionScope` | accepted | Go field `ActionScope` |
| `project_id` | `string` | accepted | Go field `ProjectID` |
| `run_id` | `string` | accepted | Go field `RunID` |
| `merge_policy_id` | `string` | accepted | Go field `MergePolicyID` |
| `pr_ref` | `string` | optional (`omitempty`) | Go field `PRRef` |
| `target_resource` | `string` | accepted | Go field `TargetResource` |


### 3.3 Sessions, Trigram Search, Watermark SSE, Frozen Topic Shares & Agent Runs

Append-only session events, Japanese/English FTS5 trigram search, point-in-time fork isolation, deterministic SSE replay, irreversible tombstones, terminating agent loop, worktree snapshots/rewind, and `LINE#HASH` atomic edits.

#### `GET /api/v1/artifacts/{artifact_id}` (`getToolOverflow`)

- **Summary**: Retrieve a verified tool result by artifact ID while its source event exists (admin only)
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleToolArtifact` (`internal/api/sessions_runs.go:44`)
- **Path Parameters**: `artifact_id`
- **HTTP Status Codes**: `200` (Full result and SHA-256), `401`, `403` (Admin token required), `404` (Artifact unavailable)
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `artifact_id`, `text`, `sha256`

#### `GET /api/v1/sessions` (`listSessions`)

- **Summary**: Index project conversations and runs including empty sessions (keyset-paginated via optional cursor and limit)
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleListSessions` (`internal/api/server.go:454`)
- **HTTP Status Codes**: `200` (Project session and run index page with has_more and next_cursor), `400` (Invalid cursor or limit query parameter), `401`, `403`, `500` (Session index unavailable)
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `project_id`, `sessions`, `has_more`, `next_cursor`

#### `POST /api/v1/sessions/{session_id}/events` (`appendSessionEvent`)

- **Summary**: Append an event to a session and index into Japanese trigram FTS5
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleAppendEvent` (`internal/api/sessions_runs.go:59`)
- **Path Parameters**: `session_id`
- **HTTP Status Codes**: `201` (Event appended), `400`, `401`, `403`, `409`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `artifact_id`, `event_id`, `session_id`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `run_id` | `string` | accepted | Go field `RunID` |
| `kind` | `string` | accepted | Go field `Kind` |
| `text` | `string` | accepted | Go field `Text` |
| `trust` | `string` | accepted | Go field `Trust` |
| `turn_seq` | `int` | accepted | Go field `TurnSeq` |

#### `GET /api/v1/sessions/{session_id}/events` (`getSessionEvents`)

- **Summary**: List visible events respecting point-in-time fork ceiling
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleGetSessionEvents` (`internal/api/sessions_runs.go:80`)
- **Path Parameters**: `session_id`
- **Query Parameters**: `after_event_id`
- **HTTP Status Codes**: `200` (Visible events), `401`, `403`, `404`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `session_id`, `events`

#### `POST /api/v1/sessions/{session_id}/fork` (`forkSession`)

- **Summary**: Create a point-in-time isolated child session at forked_at_event_id
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleForkSession` (`internal/api/sessions_runs.go:91`)
- **Path Parameters**: `session_id`
- **HTTP Status Codes**: `201` (Session forked), `400`, `401`, `403`, `409`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `parent_session_id`, `child_session_id`, `forked_at_event_id`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `child_session_id` | `string` | accepted | Go field `ChildSessionID` |
| `title` | `string` | accepted | Go field `Title` |
| `forked_at_event_id` | `int64` | accepted | Go field `ForkedAtEventID` |

#### `GET /api/v1/sessions/{session_id}/stream` (`streamSessionSSE`)

- **Summary**: Replay session events after watermark K and emit replay_sync SSE watermark
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleSessionStreamSSE` (`internal/api/session_stream.go:27`)
- **Path Parameters**: `session_id`
- **HTTP Status Codes**: `200` (text/event-stream SSE replay), `400` (Invalid or conflicting after_event_id and Last-Event-ID cursors), `401`, `403`, `404`
- **SSE Wire Format (`text/event-stream`)**: Replays visible events `after_event_id < id <= W` as `id: <event_id>\nevent: session_event\ndata: <EventJSON>\n\n`, followed deterministically by `event: replay_sync\ndata: {"watermark_event_id":<W>}\n\n`.

#### `POST /api/v1/sessions/{session_id}/compact` (`compactSession`)

- **Summary**: Deterministically compact session history while re-injecting authoritative SQLite taint, approvals, and snapshot facts
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleCompactSession` (`internal/api/v120_routes.go:312`)
- **Path Parameters**: `session_id`
- **HTTP Status Codes**: `200` (Session compaction summary), `401`, `403`, `404` (Session not found)
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `session_id`, `event_count`, `active_taint_class`, `summary`
- **Additional / Conditional `2xx` JSON Keys**: `pending_approvals`, `latest_tree_sha`

#### `DELETE /api/v1/events/{event_id}` (`deleteEventTombstone`)

- **Summary**: Permanently scrub an event and propagate irreversible tombstones to topic shares
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleDeleteEventTombstone` (`internal/api/sessions_runs.go:119`)
- **Path Parameters**: `event_id`
- **HTTP Status Codes**: `200` (Tombstone applied), `400`, `401`, `403`, `404`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `deleted_event_id`, `tombstone_scrubbed`

#### `POST /api/v1/topics/share` (`createTopicShare`)

- **Summary**: Create a project-confined frozen topic excerpt share
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleCreateTopicShare` (`internal/api/sessions_runs.go:132`)
- **HTTP Status Codes**: `201` (Frozen share created), `400`, `401`, `403`, `409`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `share_id`, `frozen_max_event_id`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `share_id` | `string` | accepted | Go field `ShareID` |
| `project_id` | `string` | accepted | Go field `ProjectID` |
| `source_session_id` | `string` | accepted | Go field `SourceSessionID` |
| `target_session_id` | `string` | accepted | Go field `TargetSessionID` |
| `shared_by` | `string` | accepted | Go field `SharedBy` |
| `frozen_max_event_id` | `int64` | accepted | Go field `FrozenMaxEventID` |
| `event_ids` | `[]int64` | accepted | Go field `EventIDs` |

#### `GET /api/v1/topics/share/{share_id}` (`getTopicShare`)

- **Summary**: Retrieve items in a frozen topic share
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleGetTopicShare` (`internal/api/sessions_runs.go:162`)
- **Path Parameters**: `share_id`
- **HTTP Status Codes**: `200` (Topic share items), `401`, `403`, `500`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `share_id`, `items`

#### `PATCH /api/v1/topics/share-items/{item_id}` (`mutateShareItem`)

- **Summary**: Attempt mutation on a share item (irreversible tombstone trigger guard)
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleMutateShareItem` (`internal/api/sessions_runs.go:172`)
- **Path Parameters**: `item_id`
- **HTTP Status Codes**: `200` (Share item updated), `400`, `401`, `403`, `409` (Blocked by irreversible tombstone trigger)
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `item_id`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `excerpt_text` | `string` | accepted | Go field `ExcerptText` |
| `scrubbed_tombstone` | `int` | accepted | Go field `ScrubbedTombstone` |

#### `GET /api/v1/search` (`searchTrigram`)

- **Summary**: Full-text Japanese/English trigram search across project events
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleSearchTrigram` (`internal/api/sessions_runs.go:196`)
- **Query Parameters**: `q`
- **HTTP Status Codes**: `200` (Search results), `400`, `401`, `403`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `query`, `results`

#### `POST /api/v1/sessions/{session_id}/runs` (`createRun`)

- **Summary**: Create an idempotent agent run or perform dry-run micro-USD cost estimation
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleCreateRun` (`internal/api/sessions_runs.go:210`)
- **Path Parameters**: `session_id`
- **Query Parameters**: `dry_estimate`
- **HTTP Status Codes**: `200` (Dry cost estimate), `202` (Run accepted), `400`, `401`, `403`, `409`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `run_id`
- **Additional / Conditional `2xx` JSON Keys**: `dry_estimate`, `p50_micro_usd`, `p90_micro_usd`, `deduplicated`, `status`, `taint_class`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `run_id` | `string` | accepted | Go field `RunID` |
| `idempotency_key` | `string` | accepted | Go field `IdempotencyKey` |
| `prompt` | `string` | accepted | Go field `Prompt` |
| `requester_principal_id` | `string` | accepted | Go field `RequesterID` |
| `taint_class` | `principal.TaintClass` | accepted | Go field `TaintClass` |

#### `GET /api/v1/runs/{run_id}` (`getRun`)

- **Summary**: Retrieve run status, taint_class, and human_takeover state
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleGetRun` (`internal/api/sessions_runs.go:305`)
- **Path Parameters**: `run_id`
- **HTTP Status Codes**: `200` (Run metadata), `401`, `403`, `404` (Run not found in this project)
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `run_id`, `status`, `taint_class`, `human_takeover`
- **Additional / Conditional `2xx` JSON Keys**: `stop_reason`

#### `POST /api/v1/runs/{run_id}/taint` (`escalateRunTaint`)

- **Summary**: Escalate run taint_class monotonically (none <= repo_pinned <= external)
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleEscalateRunTaint` (`internal/api/sessions_runs.go:325`)
- **Path Parameters**: `run_id`
- **HTTP Status Codes**: `200` (Taint updated), `400`, `401`, `403`, `404`, `409` (Monotonic downgrade blocked)
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `run_id`, `taint_class`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `taint_class` | `string` | accepted | Go field `TaintClass` |
| `force_raw_db` | `bool` | accepted | Go field `ForceRawDB` |

#### `POST /api/v1/runs/{run_id}/takeover` (`takeoverRun`)

- **Summary**: Pause autonomous step execution under human takeover
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleRunTakeover` (`internal/api/sessions_runs.go:363`)
- **Path Parameters**: `run_id`
- **HTTP Status Codes**: `200` (Effective state after the transaction including terminal no-ops), `401`, `403`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `run_id`, `human_takeover`

#### `POST /api/v1/runs/{run_id}/return-control` (`returnRunControl`)

- **Summary**: Return run execution control from human takeover
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleRunReturnControl` (`internal/api/sessions_runs.go:367`)
- **Path Parameters**: `run_id`
- **HTTP Status Codes**: `200` (Effective state after the transaction including terminal no-ops), `401`, `403`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `run_id`, `human_takeover`

#### `POST /api/v1/runs/{run_id}/step` (`stepRunTransition`)

- **Summary**: Advance Lean-verified terminating agent loop state machine
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleRunStepTransition` (`internal/api/sessions_runs.go:381`)
- **Path Parameters**: `run_id`
- **HTTP Status Codes**: `200` (Next loop state), `400`, `401`, `403`, `404` (Run not found), `409` (Run already in terminal state), `500`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `run_id`, `state`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `config` | `*run.LoopConfig` | optional (`omitempty`) | Go field `Config` |
| `config.MaxTurns` | `int` | accepted | Go field `MaxTurns` |
| `config.MaxToolCalls` | `int` | accepted | Go field `MaxToolCalls` |
| `config.ConsecutiveLimit` | `int` | accepted | Go field `ConsecutiveLimit` |
| `config.WindowRepeatLimit` | `int` | accepted | Go field `WindowRepeatLimit` |
| `config.StallWindowSteps` | `int` | accepted | Go field `StallWindowSteps` |
| `obs` | `run.StepObs` | accepted | Go field `Obs` |
| `obs.approval_id` | `string` | optional (`omitempty`) | Go field `ApprovalID` |
| `obs.resume_approval_id` | `string` | optional (`omitempty`) | Go field `ResumeApprovalID` |
| `obs.canary_score_bps` | `*int64` | optional (`omitempty`) | Go field `CanaryScore` |
| `obs.ModelCompleted` | `bool` | accepted | Go field `ModelCompleted` |
| `obs.NewToolCalls` | `int` | accepted | Go field `NewToolCalls` |
| `obs.SameAsPrevCall` | `bool` | accepted | Go field `SameAsPrevCall` |
| `obs.WindowMatches` | `int` | accepted | Go field `WindowMatches` |
| `obs.MadeProgress` | `bool` | accepted | Go field `MadeProgress` |
| `obs.TreeCycled` | `bool` | accepted | Go field `TreeCycled` |
| `obs.NeedsApproval` | `bool` | accepted | Go field `NeedsApproval` |
| `obs.BudgetOK` | `bool` | accepted | Go field `BudgetOK` |

#### `POST /api/v1/runs/{run_id}/cancel` (`cancelRun`)

- **Summary**: Cancel active work and release eligible reservations or return the existing terminal state
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleCancelRun` (`internal/api/v120_routes.go:41`)
- **Path Parameters**: `run_id`
- **HTTP Status Codes**: `200` (Effective state after the transaction including terminal no-ops), `400` (Invalid cancellation request), `401`, `403`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `run_id`, `status`, `stop_reason`, `canceled_effects`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `reason` | `string` | accepted | Go field `Reason` |

#### `GET /api/v1/runs/{run_id}/trace` (`getRunTrace`)

- **Summary**: Retrieve structured run_spans execution trace for a run
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleGetRunTrace` (`internal/api/v120_routes.go:286`)
- **Path Parameters**: `run_id`
- **HTTP Status Codes**: `200` (Execution trace spans), `401`, `403`, `500`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `run_id`, `spans`

#### `POST /api/v1/runs/{run_id}/snapshots` (`recordStepSnapshot`)

- **Summary**: Capture deterministic worktree git tree SHA via SafeGitCommand temp index
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleRecordSnapshot` (`internal/api/sessions_runs.go:409`)
- **Path Parameters**: `run_id`
- **HTTP Status Codes**: `201` (Snapshot recorded), `400`, `401`, `403`, `409`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `run_id`, `step_no`, `tree_sha`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `step_no` | `int` | accepted | Go field `StepNo` |

#### `POST /api/v1/runs/{run_id}/rewind` (`rewindRunToStep`)

- **Summary**: Restore worktree to exact snapshot tree SHA using ls-tree -z and post-rewind tree verification
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleRewind` (`internal/api/sessions_runs.go:425`)
- **Path Parameters**: `run_id`
- **HTTP Status Codes**: `200` (Worktree restored), `400`, `401`, `403`, `404`, `409`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `run_id`, `rewound_step_no`, `restored_tree_sha`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `step_no` | `int` | accepted | Go field `StepNo` |
| `expected_tree_sha` | `string` | optional (`omitempty`) | Go field `Expected` |

#### `POST /api/v1/tools/hash-edit` (`applyHashEdit`)

- **Summary**: Atomically apply LINE#HASH anchored edits inside os.OpenRoot with CAS conflict detection
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleHashEdit` (`internal/api/sessions_runs.go:451`)
- **HTTP Status Codes**: `200` (Edit applied), `400`, `401`, `403` (Secret or symlink target forbidden), `409` (Hash mismatch or concurrent edit)
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `content`
- **Additional / Conditional `2xx` JSON Keys**: `path`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `path` | `string` | optional (`omitempty`) | Go field `Path` |
| `expected_file_sha256` | `string` | optional (`omitempty`) | Go field `ExpectedFileSHA256` |
| `buffer` | `string` | optional (`omitempty`) | Go field `Buffer` |
| `hunks` | `[]tools.EditHunk` | accepted | Go field `Hunks` |
| `hunks[].start_line` | `int` | accepted | Go field `StartLine` |
| `hunks[].end_line` | `int` | optional (`omitempty`) | Go field `EndLine` |
| `hunks[].expected_hash` | `string` | accepted | Go field `ExpectedHash` |
| `hunks[].end_hash` | `string` | optional (`omitempty`) | Go field `EndHash` |
| `hunks[].replacement` | `string` | accepted | Go field `Replacement` |
| `hunks[].delete_lines` | `bool` | optional (`omitempty`) | Go field `DeleteLines` |

#### `POST /api/v1/tools/hash-read` (`readHashRange`)

- **Summary**: Read a confined LINE#HASH slice or set plain_text to true for complete UTF-8 text up to 512 KiB
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleHashRead` (`internal/api/v120_routes.go:322`)
- **HTTP Status Codes**: `200` (Tagged file slice or complete text with SHA-256), `400`, `401`, `403` (Secret or symlink target forbidden), `404` (Workspace file missing (code file_missing)), `422` (Plain text is not UTF-8 or exceeds 512 KiB), `500` (Workspace read failed)
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `path`, `file_sha256`, `total_lines`, `content`
- **Additional / Conditional `2xx` JSON Keys**: `truncated`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `path` | `string` | accepted | Go field `Path` |
| `plain_text` | `bool` | optional (`omitempty`) | Go field `PlainText` |
| `start_line` | `int` | optional (`omitempty`) | Go field `StartLine` |
| `end_line` | `int` | optional (`omitempty`) | Go field `EndLine` |

#### `POST /api/v1/tools/search` (`searchWorkspaceConfined`)

- **Summary**: Perform a bounded symlink-free secret-safe workspace search returning LINE#HASH hits
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleWorkspaceSearch` (`internal/api/v120_routes.go:356`)
- **HTTP Status Codes**: `200` (Search hits), `400`, `401`, `403`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `query`, `hits`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `query` | `string` | accepted | Go field `Query` |
| `max_hits` | `int` | optional (`omitempty`) | Go field `MaxHits` |

#### `POST /api/v1/mcp/verify-pins` (`verifyMCPToolPins`)

- **Summary**: Pin or verify MCP tool descriptors in mcp_tool_pins and drop rug-pulled tool mutations
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleVerifyMCPToolPins` (`internal/api/v120_routes.go:373`)
- **HTTP Status Codes**: `200` (Tool pin verification result), `400`, `401`, `403`, `409`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `server_id`, `pinned`, `dropped`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `server_id` | `string` | accepted | Go field `ServerID` |
| `approve_new` | `*bool` | optional (`omitempty`) | Go field `ApproveNew` |
| `tools` | `[]profile.MCPToolPinInput` | accepted | Go field `Tools` |
| `tools[].tool_name` | `string` | accepted | Go field `ToolName` |
| `tools[].description` | `string` | accepted | Go field `Description` |
| `tools[].schema_json` | `string` | accepted | Go field `SchemaJSON` |
| `tools[].side_effect_class` | `string` | optional (`omitempty`) | Go field `SideEffectClass` |


### 3.4 2-Axis Egress Control, Space Consent & Single-Winner Transactional Outbox

Project inference/channel egress posture updates (with live CONNECT tunnel revocation), peer connector registration, external AI consent scrubbing, and single-winner outbox leases.

#### `PUT /api/v1/projects/{project_id}/egress` (`updateProjectEgress`)

- **Summary**: Update 2-axis egress posture, evict/cancel cloud dispatches, and revoke active CONNECT tunnels
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleUpdateProjectEgress` (`internal/api/egress_outbox.go:24`)
- **Path Parameters**: `project_id`
- **HTTP Status Codes**: `200` (Egress updated), `400`, `401`, `403`, `409`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `project_id`, `inference_egress`, `channel_connector_egress`, `revoked_active_tunnels`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `inference_egress` | `string` | accepted | Go field `InferenceEgress` |
| `channel_connector_egress` | `string` | accepted | Go field `ChannelEgress` |

#### `POST /api/v1/peer-connectors` (`createPeerConnector`)

- **Summary**: Register a peer connector enforcing transport x trust_zone soundness
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleCreatePeerConnector` (`internal/api/egress_outbox.go:66`)
- **HTTP Status Codes**: `201` (Connector registered), `400`, `401`, `403`, `409`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `connector_id`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `connector_id` | `string` | accepted | Go field `ConnectorID` |
| `peer_principal_id` | `string` | accepted | Go field `PeerPrincipalID` |
| `vendor` | `string` | accepted | Go field `Vendor` |
| `transport` | `string` | accepted | Go field `Transport` |
| `auth_kind` | `string` | accepted | Go field `AuthKind` |
| `credential_ref` | `string` | accepted | Go field `CredentialRef` |
| `owner_principal_id` | `string` | optional (`omitempty`) | Go field `OwnerID` |
| `model_family` | `string` | accepted | Go field `ModelFamily` |
| `trust_zone` | `string` | accepted | Go field `TrustZone` |
| `enabled` | `*int` | optional (`omitempty`) | Go field `Enabled` |

#### `POST /api/v1/sessions/{session_id}/members` (`addSpaceMember`)

- **Summary**: Add a member to a collaboration space enforcing external cloud worktree prohibition
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleAddSpaceMember` (`internal/api/egress_outbox.go:144`)
- **Path Parameters**: `session_id`
- **HTTP Status Codes**: `201` (Space member added), `400`, `401`, `403`, `409`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `session_id`, `principal_id`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `project_id` | `string` | accepted | Go field `ProjectID` |
| `principal_id` | `string` | accepted | Go field `PrincipalID` |
| `collab_role` | `string` | accepted | Go field `CollabRole` |
| `editor_mode` | `string` | accepted | Go field `EditorMode` |
| `consent_external_ai` | `int` | accepted | Go field `Consent` |

#### `PATCH /api/v1/sessions/{session_id}/members/{principal_id}/consent` (`updateMemberConsent`)

- **Summary**: Update external AI consent (revocation automatically scrubs prepared peer_dispatch rows)
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleUpdateMemberConsent` (`internal/api/egress_outbox.go:191`)
- **Path Parameters**: `session_id`, `principal_id`
- **HTTP Status Codes**: `200` (Consent updated), `400`, `401`, `403`, `409`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `session_id`, `principal_id`, `consent_external_ai`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `consent_external_ai` | `int` | accepted | Go field `Consent` |

#### `POST /api/v1/outbox/peer-dispatch` (`preparePeerDispatch`)

- **Summary**: Enqueue a governed peer_dispatch effect in transactional outbox
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handlePreparePeerDispatch` (`internal/api/egress_outbox.go:215`)
- **HTTP Status Codes**: `201` (Outbox effect prepared), `400`, `401`, `403`, `409`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `effect_id`, `packet_sha256`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `effect_id` | `string` | accepted | Go field `EffectID` |
| `project_id` | `string` | accepted | Go field `ProjectID` |
| `session_id` | `string` | accepted | Go field `SessionID` |
| `connector_id` | `string` | accepted | Go field `ConnectorID` |
| `target_peer` | `string` | accepted | Go field `TargetPeer` |
| `payload_json` | `string` | accepted | Go field `PayloadJSON` |
| `approval_id` | `string` | optional (`omitempty`) | Go field `ApprovalID` |
| `unleased` | `bool` | accepted | Go field `Unleased` |

#### `POST /api/v1/outbox/{effect_id}/claim` (`claimOutboxLease`)

- **Summary**: Atomically claim exclusive single-winner outbox worker lease
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleClaimOutboxLease` (`internal/api/egress_outbox.go:261`)
- **Path Parameters**: `effect_id`
- **HTTP Status Codes**: `200` (Lease claimed), `400`, `401`, `403`, `409` (Already leased or not prepared)
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `effect_id`, `claimed`, `lease_owner`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `worker_id` | `string` | accepted | Go field `WorkerID` |

#### `GET /api/v1/outbox/{effect_id}` (`getOutboxEffect`)

- **Summary**: Inspect outbox effect status, lease owner, and payload scrub state
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleGetOutboxEffect` (`internal/api/egress_outbox.go:293`)
- **Path Parameters**: `effect_id`
- **HTTP Status Codes**: `200` (Outbox effect state), `401`, `403`, `404`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `effect_id`, `status`, `payload_scrubbed`
- **Additional / Conditional `2xx` JSON Keys**: `lease_owner`, `durable_payload_json`


### 3.5 Multi-AI Collaboration Chains, Blind-Review Quorum & 5-Target Release Ledger

Hop-bounded collaboration chains, immutable Cross-Family Blind Review rounds and quorum evaluation, and 5-target Tier-1 release receipts with post-publish Auto-Yank.

#### `POST /api/v1/chains` (`createCollabChain`)

- **Summary**: Create a bounded multi-AI collaboration chain
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleCreateChain` (`internal/api/collab_release.go:33`)
- **HTTP Status Codes**: `201` (Chain created), `400`, `401`, `403`, `409`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `chain_id`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `chain_id` | `string` | accepted | Go field `ChainID` |
| `session_id` | `string` | accepted | Go field `SessionID` |
| `lead_editor_principal_id` | `string` | accepted | Go field `LeadID` |
| `lead_model_family` | `string` | accepted | Go field `LeadFamily` |
| `max_collab_hops` | `int` | accepted | Go field `MaxHops` |
| `chain_budget_micro_usd` | `int64` | accepted | Go field `BudgetMicroUSD` |

#### `POST /api/v1/chains/{chain_id}/advance` (`advanceChainHop`)

- **Summary**: Advance collaboration hop enforcing hop ceiling and chain budget checkpoint
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleAdvanceChainHop` (`internal/api/collab_release.go:83`)
- **Path Parameters**: `chain_id`
- **HTTP Status Codes**: `200` (Chain advanced), `400`, `401`, `403`, `409`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `chain_id`, `stage`, `hop_count`, `max_collab_hops`
- **Additional / Conditional `2xx` JSON Keys**: `spent_micro_usd`, `reserved_micro_usd`, `budget_micro_usd`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `next_stage` | `string` | accepted | Go field `NextStage` |
| `reserve_micro_usd` | `int64` | accepted | Go field `ReserveMicroUSD` |

#### `POST /api/v1/collab/rounds` (`createCollabRound`)

- **Summary**: Create an immutable Cross-Family Blind Review round
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleCreateCollabRound` (`internal/api/collab_release.go:139`)
- **HTTP Status Codes**: `201` (Review round created), `400`, `401`, `403`, `409`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `chain_id`, `round_no`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `chain_id` | `string` | accepted | Go field `ChainID` |
| `round_no` | `int` | accepted | Go field `RoundNo` |
| `target_sha256` | `string` | accepted | Go field `TargetSHA256` |
| `lead_principal_id` | `string` | accepted | Go field `LeadPrincipalID` |
| `lead_model_family` | `string` | accepted | Go field `LeadModelFamily` |
| `required_reviewers` | `[]string` | accepted | Go field `RequiredReviewers` |
| `min_distinct_families` | `int` | accepted | Go field `MinDistinctFamilies` |

#### `PATCH /api/v1/collab/rounds/{chain_id}/{round_no}` (`mutateCollabRound`)

- **Summary**: Attempt mutation on an immutable collab_round (blocked by SQLite trigger)
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleMutateCollabRound` (`internal/api/collab_release.go:173`)
- **Path Parameters**: `chain_id`, `round_no`
- **HTTP Status Codes**: `200`, `401`, `403`, `409` (Immutable round mutation rejected)
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `updated`

#### `POST /api/v1/collab/verdicts` (`submitReviewVerdict`)

- **Summary**: Record a blind review verdict from an independent model family
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleSubmitVerdict` (`internal/api/collab_release.go:188`)
- **HTTP Status Codes**: `201` (Verdict recorded), `400`, `401`, `403`, `409`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `verdict_id`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `verdict_id` | `string` | accepted | Go field `VerdictID` |
| `chain_id` | `string` | accepted | Go field `ChainID` |
| `round_no` | `int` | accepted | Go field `RoundNo` |
| `reviewed_target_sha256` | `string` | accepted | Go field `TargetSHA` |
| `reviewer_principal_id` | `string` | accepted | Go field `ReviewerID` |
| `model_family` | `string` | accepted | Go field `ModelFamily` |
| `verdict` | `string` | accepted | Go field `Verdict` |
| `p0_finding_count` | `int` | accepted | Go field `P0` |
| `p1_finding_count` | `int` | accepted | Go field `P1` |

#### `GET /api/v1/collab/rounds/{chain_id}/{round_no}/quorum` (`evaluateRoundQuorum`)

- **Summary**: Evaluate Cross-Family Blind Review quorum soundness
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleEvaluateQuorum` (`internal/api/collab_release.go:225`)
- **Path Parameters**: `chain_id`, `round_no`
- **HTTP Status Codes**: `200` (Quorum result), `401`, `403`, `404`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `chain_id`, `round_no`, `quorum_met`, `distinct_families_count`
- **Additional / Conditional `2xx` JSON Keys**: `all_required_responded`, `request_changes_count`, `open_p0_p1_count`, `approve_count`, `min_distinct_families`

#### `POST /api/v1/releases` (`createReleaseLedger`)

- **Summary**: Create a release ledger row requiring tag == merge commit and approved scm_release
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleCreateRelease` (`internal/api/collab_release.go:286`)
- **HTTP Status Codes**: `201` (Release ledger created), `400`, `401`, `403`, `409`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `release_id`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `release_id` | `string` | accepted | Go field `ReleaseID` |
| `semver_tag` | `string` | accepted | Go field `SemverTag` |
| `merge_commit_sha` | `string` | accepted | Go field `MergeCommitSHA` |
| `tag_target_commit_sha` | `string` | accepted | Go field `TagCommitSHA` |
| `approval_id` | `string` | accepted | Go field `ApprovalID` |

#### `POST /api/v1/releases/{release_id}/receipts` (`addReleaseAssetReceipt`)

- **Summary**: Record a Tier-1 binary asset receipt (<= 30 MiB)
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleAddReleaseReceipt` (`internal/api/collab_release.go:313`)
- **Path Parameters**: `release_id`
- **HTTP Status Codes**: `201` (Receipt recorded), `400`, `401`, `403`, `409`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `release_id`, `target_platform`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `target_platform` | `string` | accepted | Go field `TargetPlatform` |
| `asset_sha256` | `string` | accepted | Go field `AssetSHA256` |
| `byte_size` | `int64` | accepted | Go field `ByteSize` |
| `upload_status` | `string` | accepted | Go field `UploadStatus` |

#### `PATCH /api/v1/releases/{release_id}/receipts` (`mutateReleaseAssetReceipt`)

- **Summary**: Attempt post-publish receipt mutation (blocked by immutability trigger)
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleMutateReleaseReceipt` (`internal/api/collab_release.go:343`)
- **Path Parameters**: `release_id`
- **HTTP Status Codes**: `200`, `401`, `403`, `409` (Published receipt mutation rejected)
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `updated`

#### `POST /api/v1/releases/{release_id}/publish` (`publishRelease`)

- **Summary**: Transition release to published once all 5 Tier-1 targets are smoke_verified
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handlePublishRelease` (`internal/api/collab_release.go:360`)
- **Path Parameters**: `release_id`
- **HTTP Status Codes**: `200` (Release published), `401`, `403`, `409`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `release_id`, `release_stage`

#### `POST /api/v1/releases/{release_id}/rechecks` (`recordReleaseRecheck`)

- **Summary**: Record post-release asset recheck (mismatch automatically yanks release)
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleRecordReleaseRecheck` (`internal/api/collab_release.go:384`)
- **Path Parameters**: `release_id`
- **HTTP Status Codes**: `201` (Recheck recorded), `400`, `401`, `403`, `409`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `release_id`, `release_stage`, `post_release_smoke_status`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `recheck_id` | `string` | accepted | Go field `RecheckID` |
| `target_platform` | `string` | accepted | Go field `TargetPlatform` |
| `observed_sha256` | `string` | accepted | Go field `ObservedSHA` |
| `check_status` | `string` | accepted | Go field `CheckStatus` |

#### `GET /api/v1/releases/{release_id}` (`getRelease`)

- **Summary**: Get release stage and post-release smoke status
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleGetRelease` (`internal/api/collab_release.go:413`)
- **Path Parameters**: `release_id`
- **HTTP Status Codes**: `200` (Release status), `401`, `403`, `404`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `release_id`, `release_stage`, `post_release_smoke_status`
- **Additional / Conditional `2xx` JSON Keys**: `semver_tag`


### 3.6 OS Sandbox Containment, Gate-0 SCM Proxy, Merge Queue, Quarantine & MCP Endpoint

Ephemeral worktree Seatbelt/bubblewrap execution, egress domain suggestions, Git diff-bound Gate-0 SCM validation, `target_ref@head_sha` merge queue, tainted memory/skill quarantine, and Streamable HTTP MCP.

#### `POST /api/v1/sandbox/exec` (`execSandboxed`)

- **Summary**: Execute subprocess inside ephemeral worktree and OS Seatbelt/bwrap containment
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleSandboxExec` (`internal/api/phase3_routes.go:104`)
- **HTTP Status Codes**: `200` (Subprocess completed), `400`, `401`, `403`, `500`, `503`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `backend`, `exit_code`, `timed_out`, `stdout`, `stderr`, `duration_ms`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `command` | `[]string` | accepted | Go field `Command` |
| `timeout_sec` | `int` | accepted | Go field `TimeoutSec` |
| `use_egress_proxy` | `bool` | accepted | Go field `UseProxy` |
| `extra_env` | `[]string` | accepted | Go field `ExtraEnv` |

#### `GET /api/v1/egress/suggest` (`suggestEgressDomains`)

- **Summary**: List recently denied egress domains and suggested allowlist entries
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleEgressSuggest` (`internal/api/phase3_routes.go:175`)
- **HTTP Status Codes**: `200` (Denied domain suggestions), `401`, `403`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `denied_recent`, `suggested_domains`

#### `POST /api/v1/scm/validate` (`validateSCMAction`)

- **Summary**: Enforce Gate-0 Git base..head diff inspection, 1-time diff-bound override, and PR/Issue caps
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleSCMValidate` (`internal/api/phase3_routes.go:183`)
- **HTTP Status Codes**: `201` (SCM effect prepared), `400`, `401`, `403` (Protected branch or trust_core.paths violation), `409`, `429` (PR/Issue flood limit reached)
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `effect_id`, `status`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `project_id` | `string` | accepted | Go field `ProjectID` |
| `run_id` | `string` | optional (`omitempty`) | Go field `RunID` |
| `base_ref` | `string` | optional (`omitempty`) | Go field `BaseRef` |
| `head_ref` | `string` | optional (`omitempty`) | Go field `HeadRef` |
| `base_sha` | `string` | optional (`omitempty`) | Go field `BaseSHA` |
| `head_sha` | `string` | optional (`omitempty`) | Go field `HeadSHA` |
| `diff_sha256` | `string` | optional (`omitempty`) | Go field `DiffSHA256` |
| `target_kind` | `string` | accepted | Go field `TargetKind` |
| `branch_ref` | `string` | accepted | Go field `BranchRef` |
| `target_ref` | `string` | accepted | Go field `TargetRef` |
| `changed_files` | `[]string` | accepted | Go field `ChangedFiles` |
| `trust_core_approval_id` | `string` | optional (`omitempty`) | Go field `TrustCoreApprovalID` |
| `max_auto_issues_per_day` | `int` | optional (`omitempty`) | Go field `MaxAutoIssuesPerDay` |

#### `POST /api/v1/merge-queue` (`enqueueMerge`)

- **Summary**: Enqueue a PR with immutable target_ref and head_sha into serialized merge_queue
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleEnqueueMerge` (`internal/api/phase3_routes.go:208`)
- **HTTP Status Codes**: `201` (PR queued), `400`, `401`, `403`, `409`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `pr_ref`, `position`, `status`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `target_ref` | `string` | accepted | Go field `TargetRef` |
| `pr_ref` | `string` | accepted | Go field `PRRef` |
| `head_sha` | `string` | accepted | Go field `HeadSHA` |

#### `POST /api/v1/merge-queue/complete` (`completeMerge`)

- **Summary**: Mark PR merged after verifying approved scm_merge bound to target_ref@head_sha
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleCompleteMerge` (`internal/api/phase3_routes.go:226`)
- **HTTP Status Codes**: `200` (PR merged), `400`, `401`, `403`, `409` (Missing matching target_ref@head_sha approval)
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `pr_ref`, `head_sha`, `status`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `pr_ref` | `string` | accepted | Go field `PRRef` |
| `target_ref` | `string` | accepted | Go field `TargetRef` |
| `head_sha` | `string` | accepted | Go field `HeadSHA` |

#### `POST /api/v1/memory/write` (`writeGovernedMemory`)

- **Summary**: Governed memory write quarantining external-tainted runs
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleGovernedMemoryWrite` (`internal/api/phase3_routes.go:243`)
- **HTTP Status Codes**: `200` (Memory written or quarantined), `400`, `401`, `403`, `409`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `quarantined`
- **Additional / Conditional `2xx` JSON Keys**: `quarantine_id`, `effective_taint`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `scope_path` | `string` | accepted | Go field `ScopePath` |
| `content` | `string` | accepted | Go field `Content` |
| `run_id` | `string` | accepted | Go field `RunID` |
| `taint_summary` | `string` | accepted | Go field `TaintSummary` |
| `taint_class` | `principal.TaintClass` | accepted | Go field `TaintClass` |
| `manual_owner_write` | `bool` | optional (`omitempty`) | Go field `ManualOwnerWrite` |

#### `POST /api/v1/skills/quarantine` (`quarantineSkill`)

- **Summary**: Static prompt-injection/exfiltration scan and quarantine of external skill
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `handleQuarantineSkill` (`internal/api/phase3_routes.go:270`)
- **HTTP Status Codes**: `201` (Skill scanned and quarantined), `400`, `401`, `403`, `409`
- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: `skill_id`, `status`, `findings`

| Request JSON Field | Go Type | Presence | Notes |
| --- | --- | --- | --- |
| `skill_id` | `string` | accepted | Go field `SkillID` |
| `source_uri` | `string` | accepted | Go field `SourceURI` |
| `body` | `string` | accepted | Go field `Body` |

#### `POST /api/v1/mcp` (`mcpStreamableHTTP`)

- **Summary**: Governed MCP Streamable HTTP JSON-RPC 2.0 endpoint (Toolset A & Toolset B)
- **Auth**: `admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)
- **Go Handler**: `Broker.StreamableHTTPHandler` (`internal/api/server.go:118`)
- **HTTP Status Codes**: `200` (MCP JSON-RPC response), `401`, `403`
- **Protocol**: MCP Streamable HTTP (`JSON-RPC 2.0`, `Accept: application/json, text/event-stream`). Exposes the exact 6 tools documented in Section 4.

---

## 4. Governed MCP Broker Reference (Stdio & `/api/v1/mcp` Streamable HTTP)

Both `leanrein mcp-serve --project <id>` (`stdio` transport) and `POST /api/v1/mcp` (`Streamable HTTP` transport) instantiate the identical `mcp.Broker` (`internal/mcp/broker.go`) backed by the official `github.com/modelcontextprotocol/go-sdk/mcp` SDK.

| Tool Name | Toolset | Handler (`internal/mcp/broker.go`) | Summary |
| --- | --- | --- | --- |
| `consult_peer` | Toolset A (Multi-LLM Peer & Blind Review) | `handleConsultPeer` (`L210`) | Consult another LLM family (auto, local-qwen4, grok, gpt, claude, gemini) under LeanRein SQLite 2-axis Egress triggers, secret-path exclusion, and 6-tier budget controls. |
| `run_cross_family_review` | Toolset A (Multi-LLM Peer & Blind Review) | `handleCrossFamilyReview` (`L287`) | Execute an immutable Cross-Family Blind Review round across >=2 distinct model families in SQLite collab_rounds and evaluate quorum. |
| `list_models_and_quota` | Toolset A (Multi-LLM Peer & Blind Review) | `handleListModelsAndQuota` (`L311`) | List configured local and cloud LLM peers, live reachability, project 2-axis egress posture, and 6-tier daily budget usage. |
| `start_scheduled_task` | Toolset B (Inbound Governed Automation) | `handleStartScheduledTask` (`L357`) | Inbound scheduler trigger with (automation_id, fire_slot_key, params_sha256) idempotency and 409 Conflict guard. |
| `get_run_status` | Toolset B (Inbound Governed Automation) | `handleGetRunStatus` (`L383`) | Query status and taint_class of a LeanRein run_id. |
| `collect_run_result` | Toolset B (Inbound Governed Automation) | `handleCollectRunResult` (`L400`) | Collect final status and summary of a scheduled run after re-verifying active non-revoked project membership. |

### MCP Tool: `consult_peer`

- **Description**: Consult another LLM family (auto, local-qwen4, grok, gpt, claude, gemini) under LeanRein SQLite 2-axis Egress triggers, secret-path exclusion, and 6-tier budget controls.
- **Input Go Struct**: `mcp.ConsultPeerArgs` (`internal/mcp/broker.go:210`)
- **Result JSON Keys**: `code`, `retry`, `jev_route`, `result`, `peer`, `model`, `model_family`, `trust`, `packet_sha256`, `content`, `input_tokens`, `output_tokens`, `cost_micro_usd`, `latency_ms`

| Input Property | Type | Required | Schema Description |
| --- | --- | --- | --- |
| `peer` | `string` | **yes** | Target peer family: auto (Jev routed), local-qwen4, grok, gpt, claude, or gemini |
| `run_id` | `string` | no | Optional active run_id to taint as external upon peer advice ingestion |
| `model` | `string` | no | Optional explicit model slug override |
| `prompt` | `string` | **yes** | Prompt or question to dispatch |
| `context_files` | `[]string` | no | Optional workspace-relative regular file paths (no symlinks, secrets/.env automatically excluded, 128 KiB cap) |
| `max_tokens` | `*int` | no | Maximum output tokens (default 512) |

### MCP Tool: `run_cross_family_review`

- **Description**: Execute an immutable Cross-Family Blind Review round across >=2 distinct model families in SQLite collab_rounds and evaluate quorum.
- **Input Go Struct**: `mcp.CrossFamilyReviewArgs` (`internal/mcp/broker.go:287`)
- **Result JSON Keys**: `chain_id`, `round_no`, `target_sha256`, `lead_model_family`, `distinct_approving_families`, `quorum_met`, `votes`

| Input Property | Type | Required | Schema Description |
| --- | --- | --- | --- |
| `artifact_text` | `string` | **yes** | Code diff, specification, or plan text to review blindly across model families |
| `reviewers` | `[]string` | no | Reviewer peer keys (default: ['grok','gpt']) |
| `min_distinct_families` | `int` | no | Minimum distinct model families including lead (default 2) |

### MCP Tool: `list_models_and_quota`

- **Description**: List configured local and cloud LLM peers, live reachability, project 2-axis egress posture, and 6-tier daily budget usage.
- **Input Go Struct**: `mcp.EmptyArgs` (`internal/mcp/broker.go:311`)
- **Result JSON Keys**: `project_id`, `inference_egress`, `channel_connector_egress`, `local_jev_8081_reachable`, `openrouter_key_configured`, `daily_budget_micro_usd`, `usage`, `peers`
- **Input Properties**: `{}` (empty object)

### MCP Tool: `start_scheduled_task`

- **Description**: Inbound scheduler trigger with (automation_id, fire_slot_key, params_sha256) idempotency and 409 Conflict guard.
- **Input Go Struct**: `mcp.StartScheduledTaskArgs` (`internal/mcp/broker.go:357`)
- **Result JSON Keys**: `run_id`, `taint_class`, `trust`, `params_sha256`

| Input Property | Type | Required | Schema Description |
| --- | --- | --- | --- |
| `automation_id` | `string` | **yes** | Scheduled automation identifier |
| `fire_slot_key` | `string` | **yes** | Deterministic schedule slot key (e.g. RFC3339 timestamp) |
| `params` | `map[string]any` | no | Untrusted inbound schedule parameters |

### MCP Tool: `get_run_status`

- **Description**: Query status and taint_class of a LeanRein run_id.
- **Input Go Struct**: `mcp.RunIDArgs` (`internal/mcp/broker.go:383`)
- **Result JSON Keys**: `run_id`, `status`, `taint_class`

| Input Property | Type | Required | Schema Description |
| --- | --- | --- | --- |
| `run_id` | `string` | **yes** | Target LeanRein run_id |
| `principal_id` | `string` | no | Required for result collection. Must match the authenticated caller. |

### MCP Tool: `collect_run_result`

- **Description**: Collect final status and summary of a scheduled run after re-verifying active non-revoked project membership.
- **Input Go Struct**: `mcp.RunIDArgs` (`internal/mcp/broker.go:400`)
- **Result JSON Keys**: `run_id`, `project_id`, `status`, `taint_class`, `stop_reason`, `trust`

| Input Property | Type | Required | Schema Description |
| --- | --- | --- | --- |
| `run_id` | `string` | **yes** | Target LeanRein run_id |
| `principal_id` | `string` | no | Required for result collection. Must match the authenticated caller. |

---

## 5. CLI Reference (`leanrein <subcommand>`)

| Subcommand | Source Line | Flags (`default` — description) |
| --- | --- | --- |
| `leanrein version` | `cmd/leanrein/main.go:28` | *(positional or flagless)* |
| `leanrein init` | `cmd/leanrein/main.go:50` | `--project` (`default`: project ID); `--egress` (`cloud_allowed`: inference_egress (loopback_only\|trusted_lan_only\|cloud_allowed)) |
| `leanrein status` | `cmd/leanrein/main.go:68` | `--project` (`default`: project ID) |
| `leanrein usage` | `cmd/leanrein/main.go:90` | `--project` (`default`: project ID) |
| `leanrein prompt-size` | `cmd/leanrein/main.go:110` | *(positional or flagless)* |
| `leanrein devices` | `cmd/leanrein/main.go:120` | `--project` (`default`: project ID); `--revoke` (`""`: revoke device_id) |
| `leanrein hash-show` | `cmd/leanrein/main.go:152` | *(positional or flagless)* |
| `leanrein egress` | `cmd/leanrein/main.go:163` | *(positional or flagless)* |
| `leanrein sandbox-exec` | `cmd/leanrein/main.go:173` | *(positional or flagless)* |
| `leanrein ask` | `cmd/leanrein/main.go:190` | `--project` (`default`: project ID); `--cloud-peer` (`grok`: fallback cloud peer when Jev escalates); `--max-tokens` (`400`: max output tokens) |
| `leanrein consult` | `cmd/leanrein/main.go:233` | `--project` (`default`: project ID); `--peer` (`local-qwen4`: peer key (local-qwen4\|grok\|gpt\|claude\|gemini)); `--model` (`""`: optional model override); `--files` (`""`: comma-separated workspace context files); `--max-tokens` (`512`: max output tokens) |
| `leanrein review` | `cmd/leanrein/main.go:265` | `--project` (`default`: project ID); `--reviewers` (`grok,gpt`: comma-separated distinct reviewer peers); `--min-families` (`3`: minimum distinct model families including lead); `--file` (`""`: workspace file to review) |
| `leanrein mcp-serve` | `cmd/leanrein/main.go:303` | `--project` (`default`: project ID scope for MCP broker); `--principal` (`""`: explicit stdio identity for collect_run_result); `--workspace` (`""`: optional workspace root override (defaults to CWD)) |
| `leanrein serve` | `cmd/leanrein/main.go:320` | `--project` (`default`: project ID); `--addr` (`""`: override listen address) |

---

## 6. Self-Documented JSON Configuration Leaves & Formal Proof Catalog (264 Theorems)

### 6.1 `config/default.leanrein.json` (`GET /api/v1/config`)

| Section | Key | Default | Allowed Range | Description |
| --- | --- | --- | --- | --- |
| `server` | `deployment_mode` | `"local_host"` | `"local_host" \| "cf_computer"` | Runtime environment topology (local_host for physical PC/Mac/VPS, cf_computer for Phase 5 Cloudflare VM) |
| `server` | `bind_addr` | `"127.0.0.1:8420"` | `valid host:port string` | Public API HTTP/SSE listen address |
| `server` | `internal_admin_addr` | `"127.0.0.1:8421"` | `loopback host:port \| unix socket path` | Loopback/DO-only internal address for scheduler ticks and lifecycle hooks |
| `server` | `allowed_origins` | `"same-origin"` | `non-empty origin list \| "same-origin"` | Comma-separated allowed browser Origin headers for Cookie-authenticated Web/PWA requests |
| `server` | `trusted_lan_cidrs` | `""` | `comma-separated IPv4/IPv6 CIDRs \| ""` | Comma-separated CIDRs for trusted home LAN, Tailscale (100.64.0.0/10), and ZeroTier mesh subnets |
| `security` | `max_inference_egress` | `"cloud_allowed"` | `"loopback_only" \| "trusted_lan_only" \| "cloud_allowed"` | Owner ceiling for LLM/STT/TTS/VLM inference payloads |
| `security` | `max_channel_connector_egress` | `"standard"` | `"none" \| "allowlisted" \| "standard"` | Owner ceiling for external bot replies, webhooks, and connectors |
| `security` | `daily_cloud_budget_micro_usd` | `5000000` | `0 to 1000000000` | Owner-enforced daily spending cap in micro-USD (10% reserved for interactive turns) |
| `egress_proxy` | `allowed_domains` | `""` | `comma-separated hostnames \| ""` | Hostnames (leading-dot suffix match) reachable by sandboxed subprocesses via core Egress Proxy |
| `egress_proxy` | `unknown_domain_action` | `"deny"` | `"deny" \| "ask_owner"` | Action when a sandboxed subprocess requests a domain not in allowed_domains |
| `routing` | `probe_dial_timeout_ms` | `200` | `50 to 5000` | Fast mesh/LAN endpoint reachability probe timeout in milliseconds |
| `routing` | `prefill_ttft_timeout_ms` | `60000` | `1000 to 600000` | Maximum time-to-first-token deadline in milliseconds for large local prefill |
| `routing` | `min_decision_conf_bps` | `7500` | `0 to 10000` | Minimum Tier 0 classification confidence (basis points) before routing to high-reasoning endpoint |
| `routing` | `min_output_quality_bps` | `7000` | `0 to 10000` | Minimum rubric quality score (basis points) required before 1-shot escalation |
| `routing` | `reserved_interactive_slots` | `1` | `0 to 16` | Local GPU slots reserved for interactive turns (time-sliced yield when total_slots == 1) |
| `collab_and_factory` | `max_collab_hops` | `3` | `1 to 10` | Maximum AI-to-AI delegation stages per collab_chain before transitioning to waiting_human_checkpoint |
| `collab_and_factory` | `default_chain_budget_micro_usd` | `1000000` | `0 to 100000000` | Default spending ceiling in micro-USD (settled + reserved) for a single multi-AI collab_chain |
| `collab_and_factory` | `max_auto_issues_per_day` | `3` | `0 to 50` | Maximum automated Clean-Room Scout issues allowed to be filed per project per UTC day |
| `collab_and_factory` | `heartbeat_interval_sec` | `60` | `10 to 300` | Active Run liveness heartbeat interval in seconds (>3x triggers stale warning on /api/v1/status) |
| `collab_and_factory` | `loop_window_size` | `10` | `3 to 50` | Sliding history window of recent tool calls hashed by SHA-256 for ping-pong cycle detection |
| `collab_and_factory` | `loop_repeat_threshold` | `5` | `2 to 20` | Identical (tool_name, canonical_args_hash) occurrences within loop_window_size before loop warning/halt |
| `collab_and_factory` | `stall_window_steps` | `8` | `3 to 30` | Consecutive steps without new verify_cmd pass, unseen worktree tree_sha, or new Artifact before stall warning/halt |

### 6.2 `spec/LeanRein.lean` Verified Theorem Catalog (100% Covered by `internal/api/*_test.go`)

| # | Proof File | Lean 4 Theorem | Enforced API / Kernel Invariant |
| --- | --- | --- | --- |
| 1 | `spec/LeanRein/ConfigSchema.lean` | `LeanRein.ConfigSchema.ceiling_monotone` | Effective runtime security never exceeds Owner Ceiling across inference egress, channel egress, or daily budget |
| 2 | `spec/LeanRein/ConfigSchema.lean` | `LeanRein.ConfigSchema.ceiling_idempotent` | Re-applying Owner Ceiling projection is idempotent |
| 3 | `spec/LeanRein/ConfigSchema.lean` | `LeanRein.ConfigSchema.canonical_leaf_count` | Canonical Self-Documented JSON schema contains all 22 4-field configuration leaves |
| 4 | `spec/LeanRein/AgentLoop.lean` | `LeanRein.AgentLoop.terminates` | Agent step transition halts strictly once maxTurns is reached |
| 5 | `spec/LeanRein/AgentLoop.lean` | `LeanRein.AgentLoop.stall_halts_after_warning` | 8-step semantic stall or tool-call loop transitions cleanly to loopDetected after warning injection |
| 6 | `spec/LeanRein/AgentLoop.lean` | `LeanRein.AgentLoop.hop_limit_safe_checkpoint` | Multi-AI collab_chains preserve hopCount <= maxHops and spent + reserved <= budget via waitingHumanCheckpoint |
| 7 | `spec/LeanRein/CapabilityRouter.lean` | `LeanRein.CapabilityRouter.transport_zone_sound` | External transports (vendorApi, a2a, officialHarnessAcp) force externalCloud zone and forbid workspaceWorktree editing |
| 8 | `spec/LeanRein/CapabilityRouter.lean` | `LeanRein.CapabilityRouter.egress_no_leak` | External cloud peer dispatch requires cloudAllowed inference egress, non-none channel egress, enabled connector, and member consent |
| 9 | `spec/LeanRein/BudgetLedger.lean` | `LeanRein.BudgetLedger.no_overspend` | All 6 budget tiers (Owner/Project/Automation/Chain/Run/Step) preserve spent + reserved <= cap under pre-dispatch reservation |
| 10 | `spec/LeanRein/BudgetLedger.lean` | `LeanRein.BudgetLedger.parallel_unsettled_blocks_overrun` | Concurrent unsettled reservations block parallel budget overruns before settlement |
| 11 | `spec/LeanRein/BudgetLedger.lean` | `LeanRein.BudgetLedger.quota_evacuates_before_exhaustion` | Subscription plan quota window >= 95% deterministically triggers checkpointAndEvacuate |
| 12 | `spec/LeanRein/BudgetLedger.lean` | `LeanRein.BudgetLedger.unknown_outcome_no_refund_and_conserves` | Inference settlement conserves reserved micro-USD across all outcomes and never refunds dispatched_unknown |
| 13 | `spec/LeanRein/BudgetLedger.lean` | `LeanRein.BudgetLedger.tier3_automation_cap_clamps_down` | Positive DB automation_per_fire cap strictly clamps effective Tier 3 cap downward regardless of caller input |
| 14 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.ValidSnapshotEvent_refines` | Generated ValidSnapshotEvent agrees with the Lean guard for all inputs |
| 15 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.CanConsultMCP_refines` | Generated CanConsultMCP agrees with the Lean guard for all inputs |
| 16 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.CanScheduleMCP_refines` | Generated CanScheduleMCP agrees with the Lean guard for all inputs |
| 17 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.CanCollectMCP_refines` | Generated CanCollectMCP agrees with the Lean guard for all inputs |
| 18 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.ResolveStreamResumeCursor_refines` | Generated ResolveStreamResumeCursor agrees with the Lean guard for all inputs |
| 19 | `spec/LeanRein/StreamReplayLts.lean` | `LeanRein.StreamReplayLts.conflict_rejected` | StreamReplayLts conflict rejected |
| 20 | `spec/LeanRein/StreamReplayLts.lean` | `LeanRein.StreamReplayLts.accepted_step` | StreamReplayLts accepted step |
| 21 | `spec/LeanRein/StreamReplayLts.lean` | `LeanRein.StreamReplayLts.empty_sync` | StreamReplayLts empty sync |
| 22 | `spec/LeanRein/Isolation.lean` | `LeanRein.Isolation.snapshot_skew` | snapshot skew |
| 23 | `spec/LeanRein/Isolation.lean` | `LeanRein.Isolation.serial_snapshot_order` | serial snapshot order |
| 24 | `spec/LeanRein/Isolation.lean` | `LeanRein.Isolation.strict_order` | Isolation strict order |
| 25 | `spec/LeanRein/Isolation.lean` | `LeanRein.Isolation.checker_exact` | Isolation checker exact |
| 26 | `spec/LeanRein/Isolation.lean` | `LeanRein.Isolation.lost_update` | Isolation lost update |
| 27 | `spec/LeanRein/Isolation.lean` | `LeanRein.Isolation.write_skew` | Isolation write skew |
| 28 | `spec/LeanRein/ProtocolComposition.lean` | `LeanRein.ProtocolComposition.rest_replay` | rest replay |
| 29 | `spec/LeanRein/ProtocolComposition.lean` | `LeanRein.ProtocolComposition.detached_replay` | detached replay |
| 30 | `spec/LeanRein/ProtocolComposition.lean` | `LeanRein.ProtocolComposition.facts_roundtrip` | ProtocolComposition facts roundtrip |
| 31 | `spec/LeanRein/ProtocolComposition.lean` | `LeanRein.ProtocolComposition.mask_roundtrip` | ProtocolComposition mask roundtrip |
| 32 | `spec/LeanRein/RelationalSqlSpec.lean` | `LeanRein.RelationalSqlSpec.update_preserves_authorization` | Updates preserve the originally authorized amount |
| 33 | `spec/LeanRein/RelationalSqlSpec.lean` | `LeanRein.RelationalSqlSpec.unknown_charges_original` | Unknown outcomes consume the original reservation |
| 34 | `spec/LeanRein/RelationalSqlSpec.lean` | `LeanRein.RelationalSqlSpec.paid_contribution` | Only settled rows contribute a nonzero charge |
| 35 | `spec/LeanRein/ViewSerializabilitySpec.lean` | `LeanRein.ViewSerializabilitySpec.exact_view` | Two read-write transactions match some serial order exactly |
| 36 | `spec/LeanRein/ViewSerializabilitySpec.lean` | `LeanRein.ViewSerializabilitySpec.split_read` | Two initial reads cannot both precede the other transaction in a serial view |
| 37 | `spec/LeanRein/HoldLifecycleSpec.lean` | `LeanRein.HoldLifecycleSpec.timely_confirmation` | Timely confirmations charge the lesser of reported usage and authorization |
| 38 | `spec/LeanRein/HoldLifecycleSpec.lean` | `LeanRein.HoldLifecycleSpec.expired_confirmation` | Confirmations after expiry cannot change the hold |
| 39 | `spec/LeanRein/HoldLifecycleSpec.lean` | `LeanRein.HoldLifecycleSpec.no_over_capture` | A capture cannot exceed its hold |
| 40 | `spec/LeanRein/HoldLifecycleSpec.lean` | `LeanRein.HoldLifecycleSpec.terminal_hold_irreversible` | Terminal holds cannot be charged or recovered again |
| 41 | `spec/LeanRein/HoldLifecycleSpec.lean` | `LeanRein.HoldLifecycleSpec.idempotent_retry_preserves_state` | Repeated capture and lease recovery preserve balances |
| 42 | `spec/LeanRein/CheckpointResumeContract.lean` | `LeanRein.CheckpointResumeContract.once` | A parked request can resume only once |
| 43 | `spec/LeanRein/CheckpointResumeContract.lean` | `LeanRein.CheckpointResumeContract.stale` | A different approval cannot resume the parked request |
| 44 | `spec/LeanRein/RelationalSqlSpec.lean` | `LeanRein.RelationalSqlSpec.Derivation.exact_closure` | Derivation.exact closure |
| 45 | `spec/LeanRein/RelationalSqlSpec.lean` | `LeanRein.RelationalSqlSpec.amount_exact` | RelationalSqlSpec amount exact |
| 46 | `spec/LeanRein/ProtocolComposition.lean` | `LeanRein.ProtocolComposition.guard_exact` | MCP admission iff SOP |
| 47 | `spec/LeanRein/ProtocolComposition.lean` | `LeanRein.ProtocolComposition.revoked_reads` | Revocation blocks resumption and collection |
| 48 | `spec/LeanRein/ProtocolComposition.lean` | `LeanRein.ProtocolComposition.taint_blocks` | External input blocks delegation and downgrade |
| 49 | `spec/LeanRein/ProtocolComposition.lean` | `LeanRein.ProtocolComposition.single_use` | One approval per effect |
| 50 | `spec/LeanRein/ProtocolComposition.lean` | `LeanRein.ProtocolComposition.distinct_bindings` | Scheduler and REST binding exclusion |
| 51 | `spec/LeanRein/ProtocolComposition.lean` | `LeanRein.ProtocolComposition.monotone` | Composition preserves irreversible facts |
| 52 | `spec/LeanRein/McpBoundary.lean` | `LeanRein.McpBoundary.scope_sound` | McpBoundary scope sound |
| 53 | `spec/LeanRein/McpBoundary.lean` | `LeanRein.McpBoundary.counterexamples` | McpBoundary counterexamples |
| 54 | `spec/LeanRein/McpBoundary.lean` | `LeanRein.McpBoundary.bounded` | McpBoundary bounded |
| 55 | `spec/LeanRein/SessionRun.lean` | `LeanRein.SessionRun.fork_point_in_time_isolated` | Forked sessions cannot observe parent events appended after fork_max_event_seq |
| 56 | `spec/LeanRein/SessionRun.lean` | `LeanRein.SessionRun.multi_level_fork_preserves_ancestry` | Multi-level forked sessions preserve all visible ancestor events <= cumulative min(fork_max_seq) |
| 57 | `spec/LeanRein/SessionRun.lean` | `LeanRein.SessionRun.share_same_project_and_frozen` | Cross-space shared snapshots forbid cross-project leakage and freeze visibility at snapshotMaxSeq |
| 58 | `spec/LeanRein/SessionRun.lean` | `LeanRein.SessionRun.tombstone_irreversible` | GDPR tombstoned session events cannot be restored or overwritten |
| 59 | `spec/LeanRein/SessionRun.lean` | `LeanRein.SessionRun.outbox_single_winner_and_revoke_cancel` | Outbox lease admits at most one concurrent worker and cancels queued/leased sends upon revocation or egress downgrade |
| 60 | `spec/LeanRein/SessionRun.lean` | `LeanRein.SessionRun.packet_files_confined` | Peer dispatch context_files are strictly confined under workspace root, regular files, non-symlinks, and non-secret paths |
| 61 | `spec/LeanRein/ApprovalAcl.lean` | `LeanRein.ApprovalAcl.taint_monotonic` | Run taint_class escalates monotonically (none <= repoPinned <= external) and never downgrades |
| 62 | `spec/LeanRein/ApprovalAcl.lean` | `LeanRein.ApprovalAcl.write_local_no_approval_fatigue` | Isolated worktree write_local stays at 1500 bps (< 2500 auto-allow threshold) regardless of taint_class |
| 63 | `spec/LeanRein/ApprovalAcl.lean` | `LeanRein.ApprovalAcl.high_risk_requires_fresh_biometric_challenge` | Single-device approval with risk >= 7500 bps requires hardwareBiometric assurance and a fresh 1-time challenge |
| 64 | `spec/LeanRein/ApprovalAcl.lean` | `LeanRein.ApprovalAcl.delegated_policy_blocks_external_taint_release` | Delegated owner_playbooks never auto-approve external-tainted runs or merge/release/trust-core actions |
| 65 | `spec/LeanRein/ApprovalAcl.lean` | `LeanRein.ApprovalAcl.cross_family_quorum_sound` | Blind review quorum guarantees all required reviewers, 0 request_changes, 0 P0/P1, >=2 approvals, and distinct model families |
| 66 | `spec/LeanRein/ApprovalAcl.lean` | `LeanRein.ApprovalAcl.release_requires_five_smoke_and_auto_yanks` | Release publication requires tag==merge SHA and 5 smoke-verified <=30 MiB Tier-1 binaries, and failed rechecks auto-yank |
| 67 | `spec/LeanRein/ApprovalAcl.lean` | `LeanRein.ApprovalAcl.memory_write_taint_join_monotone` | Memory write taint join is monotone in both DB run taint and input taint, and DB taint > none never produces a clean write |
| 68 | `spec/LeanRein/HashEdit.lean` | `LeanRein.HashEdit.atomic_preserve_on_mismatch` | Hash-Anchored Edit preserves original file lines untouched on any LINE#HASH mismatch |
| 69 | `spec/LeanRein/HashEdit.lean` | `LeanRein.HashEdit.rewind_restores_exact_tree` | Worktree step rewind deterministically restores the exact pre-edit git tree SHA |
| 70 | `spec/LeanRein/OracleKernel.lean` | `LeanRein.OracleKernel.risk_all_480_kernel_sound` | Kernel reduction (by decide) verifies all 480 risk combinations satisfy bounds, floors, and external-taint auto-approve bans |
| 71 | `spec/LeanRein/OracleKernel.lean` | `LeanRein.OracleKernel.egress_all_36_kernel_sound` | Kernel reduction (by decide) verifies all 36 egress combinations enforce local_only, consent, and loopback soundness |
| 72 | `spec/LeanRein/GoRefinement.lean` | `LeanRein.GoRefinement.go_compute_risk_refines_spec` | Go wire-string risk model refines Lean computeRiskBps identically across all 480 closed enum combinations |
| 73 | `spec/LeanRein/GoRefinement.lean` | `LeanRein.GoRefinement.go_escalate_taint_unknown_fail_closed` | Go EscalateTaint fails closed to external for any unbounded unknown wire string |
| 74 | `spec/LeanRein/GoRefinement.lean` | `LeanRein.GoRefinement.go_auto_approve_unknown_fail_closed` | Go CanAutoApproveViaPlaybook fails closed to false for any unbounded unknown taint string |
| 75 | `spec/LeanRein/SQLTriggerSpec.lean` | `LeanRein.SQLTriggerSpec.sql_taint_trigger_forbids_downgrade` | SQLite runs_taint_monotonic trigger WHEN/RAISE predicate aborts every taint downgrade |
| 76 | `spec/LeanRein/SQLTriggerSpec.lean` | `LeanRein.SQLTriggerSpec.sql_effect_trigger_requires_valid_approval` | SQLite external_effects_consume_approval trigger aborts unapproved tainted sends and invalid/expired/mismatched approvals |
| 77 | `spec/LeanRein/Proofs/Policy.lean` | `LeanRein.Policy.ClampTaintRank.correct` | Machine-extracted go2lean ClampTaintRank clamps out-of-range taint ranks fail-closed to external (2) |
| 78 | `spec/LeanRein/Proofs/Policy.lean` | `LeanRein.Policy.IsTerminalRunStatus.correct` | Machine-extracted go2lean IsTerminalRunStatus identifies completed/cancelled/failed as absorbing terminals |
| 79 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.bindPeer_guard` | #216 CanBindAIPeerConnector governance invariant and generated policy agreement |
| 80 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.bindPeer_refines` | #216 CanBindAIPeerConnector governance invariant and generated policy agreement |
| 81 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.peer_binding_sound` | #216 CanBindAIPeerConnector governance invariant and generated policy agreement |
| 82 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.bindACP_guard` | #216 CanBindACPOwner governance invariant and generated policy agreement |
| 83 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.bindACP_refines` | #216 CanBindACPOwner governance invariant and generated policy agreement |
| 84 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.acp_human_owner` | #216 CanBindACPOwner governance invariant and generated policy agreement |
| 85 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.assignRole_guard` | #216 CanAssignProjectRole governance invariant and generated policy agreement |
| 86 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.assignRole_refines` | #216 CanAssignProjectRole governance invariant and generated policy agreement |
| 87 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.nonhuman_role` | #216 CanAssignProjectRole governance invariant and generated policy agreement |
| 88 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.mutateOwner_guard` | #216 CanMutateProjectOwner governance invariant and generated policy agreement |
| 89 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.mutateOwner_refines` | #216 CanMutateProjectOwner governance invariant and generated policy agreement |
| 90 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.last_owner_stays` | #216 CanMutateProjectOwner governance invariant and generated policy agreement |
| 91 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.verifyOriginExact_refines` | Machine-extracted go2lean VerifyOriginExact refines strict exact non-empty WebAuthn origin equality with zero panics |
| 92 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.v132_prefix_origin_not_refines` | Regression proof that v1.3.2 prefix-matching origin check violates RefinesOrigin |
| 93 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.verifyHardwareBiometric_refines` | Machine-extracted go2lean VerifyHardwareBiometricAssurance requires both hardware attestation and UV flag |
| 94 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.escalateTaintRank_refines` | Machine-extracted go2lean EscalateTaintRank refines monotonic fail-closed taint escalation |
| 95 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.allowExternalEffect_refines` | Machine-extracted go2lean AllowExternalEffect refines approval guard for external tainted sinks |
| 96 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.clampPositiveCap_refines` | Machine-extracted go2lean ClampPositiveCap refines downward server/DB budget cap clamping |
| 97 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.canRefundOnCancel_refines` | Machine-extracted go2lean CanRefundOnCancel permits refund strictly when inFlightEffects == 0 and activeInferenceCalls == 0 |
| 98 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.isSafeTargetRef_refines` | Machine-extracted go2lean IsSafeTargetRef refines Git target ref safety guard with zero panics |
| 99 | `spec/LeanRein/Constants.lean` | `LeanRein.Constants.risk_cliffs_strictly_ordered` | All Lean-generated risk cliff constants satisfy 1500 < 2500 < 7500 < 9500 <= 10000 |
| 100 | `spec/LeanRein/Constants.lean` | `LeanRein.Constants.loop_and_ttl_cliffs_sound` | All Lean-generated loop, stall, quota (95%), compaction (20), and TTL cliffs are positive and ordered |
| 101 | `spec/LeanRein/SQLSchemaSSOT.lean` | `LeanRein.SQLSchemaSSOT.sql_ssot_external_kinds_complete` | SQLSchemaSSOT governs all 9 external target_kind values synced with db/schema.sql |
| 102 | `spec/LeanRein/SQLSchemaSSOT.lean` | `LeanRein.SQLSchemaSSOT.sql_ssot_critical_tables_and_triggers_nonempty` | SQLSchemaSSOT locks 12 critical tables, 59 closed CHECK enums, and 47 trigger contracts |
| 103 | `spec/LeanRein/WebPilot.lean` | `LeanRein.WebPilot.login_active` | Web pilot login_active (#214) |
| 104 | `spec/LeanRein/WebPilot.lean` | `LeanRein.WebPilot.replay` | Web pilot replay (#214) |
| 105 | `spec/LeanRein/WebPilot.lean` | `LeanRein.WebPilot.owned_write` | Web pilot owned_write (#214) |
| 106 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.all_fsms_well_formed` | All 3 SSOTIr FSMs (runs, approvals, external_effects) are well-formed with closed states and non-outgoing terminals |
| 107 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.run_reconcile_cancel_only` | runs.status reconcile_required may transition strictly and only to cancelled (#116) |
| 108 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.run_reconcile_cannot_step` | runs.status reconcile_required and terminal states cannot be stepped (#116) |
| 109 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.all_fsm_terminals_absorbing` | All terminal states across runs, approvals, and external_effects are strictly absorbing |
| 110 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.approvals_pending_only_transitions` | approvals.status allows transitions strictly from pending to approved/rejected/expired |
| 111 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.effect_terminal_and_reconcile_sound` | external_effects.status terminals are irreversible and reconcile_required resolves only to confirmed/failed |
| 112 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.taint_domain_strictly_ranked` | Unified taint_class domain ranks none=0 < repo_pinned=1 < external=2 with fail-closed unknown=2 |
| 113 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.schema_enum_registry_complete` | Unified SSOTIr enum registry covers all 59 string CHECK columns and 9/11 external target_kind values |
| 114 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.peer_joint_no_orphan_reserved` | Atomic peer dispatch x reservation joint FSM makes (prepared, reserved) unrepresentable (#131) |
| 115 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.peer_joint_recovery_idempotent` | Expired peer dispatch crash recovery is idempotent and leaves confirmed/unknown-settled rows unchanged (#129/#131) |
| 116 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.peer_joint_budget_reject_zero_res` | Atomic budget rejection terminates effect as failed with zero active reservations (#100/#131) |
| 117 | `spec/LeanRein/StatefulConformance.lean` | `LeanRein.StatefulConformance.pin_drift_rejected` | pin drift rejected |
| 118 | `spec/LeanRein/StatefulConformance.lean` | `LeanRein.StatefulConformance.stale_receipt_rejected` | stale receipt rejected |
| 119 | `spec/LeanRein/StatefulConformance.lean` | `LeanRein.StatefulConformance.unclaimed_pair` | unclaimed pair |
| 120 | `spec/LeanRein/StatefulConformance.lean` | `LeanRein.StatefulConformance.stateful_step_preserves_invariants` | Single stateful peer dispatch/crash/recovery step preserves cap, conservation, and zero-orphan invariants (#133) |
| 121 | `spec/LeanRein/StatefulConformance.lean` | `LeanRein.StatefulConformance.stateful_trace_preserves_invariants` | Arbitrary finite event traces preserve budget cap, micro-USD conservation, and zero orphan reserved (#133) |
| 122 | `spec/LeanRein/StatefulConformance.lean` | `LeanRein.StatefulConformance.stateful_downgrade_allows_in_flight_confirm` | In-flight dispatchedReserved peer call still confirms and settles after egress downgrade (#127/#133) |
| 123 | `spec/LeanRein/StatefulConformance.lean` | `LeanRein.StatefulConformance.stateful_crash_recovery_zero_orphan_and_idempotent` | Crash recovery eliminates orphan reserved rows and is idempotent on repeat execution (#129/#131/#133) |
| 124 | `spec/LeanRein/RelationalSqlSpec.lean` | `LeanRein.RelationalSqlSpec.null_cutoff_keeps_leaf` | A NULL fork cutoff stops traversal at the leaf (#226) |
| 125 | `spec/LeanRein/RelationalSqlSpec.lean` | `LeanRein.RelationalSqlSpec.null_cutoff_local_event` | A NULL fork cutoff preserves local event taint (#226) |
| 126 | `spec/LeanRein/RelationalSqlSpec.lean` | `LeanRein.RelationalSqlSpec.relational_fork_cte_monotone` | Relational algebra model of WITH RECURSIVE fork taint CTE is monotone under event appends (#133) |
| 127 | `spec/LeanRein/RelationalSqlSpec.lean` | `LeanRein.RelationalSqlSpec.relational_fork_point_in_time_isolated` | Relational fork CTE isolates child sessions from parent events appended after forked_at_event_id (#133) |
| 128 | `spec/LeanRein/RelationalSqlSpec.lean` | `LeanRein.RelationalSqlSpec.relational_usage_summary_conserves` | Relational usage_ledger aggregation conserves reserved + settled + refunded = committedTotal (#133) |
| 129 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.fsm_run_terminal_absorbing` | Machine-extracted go2lean CanTransitionRunStatus enforces Lean SSOTIr FSM absorption and reconcile_required->cancelled only |
| 130 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.fsm_run_can_step_guard` | Machine-extracted go2lean CanStepRunStatus blocks stepping reconcile_required and terminal runs |
| 131 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.fsm_approval_pending_only` | Machine-extracted go2lean CanTransitionApprovalStatus restricts transitions strictly to pending approvals |
| 132 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.fsm_effect_canceled_immutable` | Machine-extracted go2lean CanFinalizeEffect forbids finalizing canceled_before_dispatch effects |
| 133 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.fsm_stall_cliff_sound` | Machine-extracted go2lean StallAction enforces Lean-generated StallWarnSteps (8) and StallHaltSteps (9) |
| 134 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.identity_human_role_guard` | Machine-extracted go2lean CanDecideApprovalRole enforces human-only and owner-only protected scope approval |
| 135 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.identity_same_project_share` | Machine-extracted go2lean CanShareAcrossProjects forbids cross-project topic sharing |
| 136 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.identity_fork_visibility` | Machine-extracted go2lean IsEventVisibleInFork enforces point-in-time fork event visibility |
| 137 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.identity_tombstone_irreversible` | Machine-extracted go2lean CanRestoreTombstone enforces GDPR tombstone irreversibility |
| 138 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.budget_project_airgap_and_cap` | Machine-extracted go2lean AllowProjectBudget blocks airgapped 0-budget calls and overflow-free overruns |
| 139 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.budget_bounded_settlement_conserves` | Machine-extracted go2lean BoundedSettlement conserves 0 <= settled <= reserved and never refunds unknown |
| 140 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.budget_chain_reserved_nonneg` | Machine-extracted go2lean NextChainReserved guarantees non-negative clamped chain reservation updates |
| 141 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.budget_quota_evacuate_cliff` | Machine-extracted go2lean ShouldEvacuateQuota enforces Lean-generated QuotaEvacuatePct (95%) cliff |
| 142 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.usage_ledger_reserved_only_transitions` | Lean SSOTIr usage_ledger.state FSM allows transitions only from reserved and keeps settled/unknown/refunded absorbing (#134) |
| 143 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.peer_joint_refund_forbids_confirmed_or_reconcile` | Lean SSOTIr PeerDispatchJointState forbids refunding reservations linked to confirmed or reconcile_required external_effects (#134) |
| 144 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.ast_wiring_covers_all_fsms` | Lean SSOTIr Gate 2F AST method wiring manifest covers all 4 FSM guards and joint refund invariant (#135) |
| 145 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.fsm_usage_ledger_reserved_only` | Machine-extracted go2lean CanTransitionUsageState refines usage_ledger.state reserved-only FSM (#134) |
| 146 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.settlement_amount_sound` | Extracted Go settlement amounts obey the reservation and state constraints |
| 147 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.peer_joint_refund_guard_sound` | Machine-extracted go2lean CanRefundLedgerForEffect refines PeerDispatchJointState no-refund guard (#134) |
| 148 | `spec/LeanRein/RelationalSqlSpec.lean` | `LeanRein.RelationalSqlSpec.multitable_chain_monus_conserves` | Multi-table monus conservation over collab_chains and usage_ledger preserves committed balance and budget cap (#145) |
| 149 | `spec/LeanRein/RelationalSqlSpec.lean` | `LeanRein.RelationalSqlSpec.multitable_confirmed_effect_no_refund_ledger` | Multi-table joint consistency forbids refunding any usage_ledger row linked to a confirmed or reconcile_required external_effect (#145) |
| 150 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.reconcile_chain_balance_safe` | Machine-extracted go2lean CanAutoReconcileChainBalance never overwrites unbacked balances or manual adjustments (#143) |
| 151 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.release_yanked_absorbing_and_published_yank_only` | Lean SSOTIr release_ledgers.release_stage FSM makes yanked absorbing and allows published -> yanked only (#147) |
| 152 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.merge_queue_terminals_absorbing` | Lean SSOTIr merge_queue.status FSM makes merged and aborted strictly absorbing (#147) |
| 153 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.collab_chain_terminals_absorbing` | Lean SSOTIr collab_chains.stage FSM makes completed and aborted strictly absorbing (#147) |
| 154 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.fsm_release_terminal_yanked` | Machine-extracted go2lean IsTerminalReleaseStage identifies yanked as absorbing (#147) |
| 155 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.fsm_release_stage_monotonic` | Machine-extracted go2lean CanTransitionReleaseStage enforces monotonic release pipeline & yanked absorption (#147) |
| 156 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.fsm_merge_queue_terminal` | Machine-extracted go2lean IsTerminalMergeQueueStatus identifies merged/aborted as absorbing (#147) |
| 157 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.fsm_merge_queue_transitions` | Machine-extracted go2lean CanTransitionMergeQueueStatus blocks transitions out of merged/aborted (#147) |
| 158 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.fsm_collab_chain_terminal` | Machine-extracted go2lean IsTerminalCollabChainStage identifies completed/aborted as absorbing (#147) |
| 159 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.fsm_collab_chain_transitions` | Machine-extracted go2lean CanTransitionCollabChainStage blocks transitions out of completed/aborted (#147) |
| 160 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.paired_devices_revoked_absorbing` | Lean SSOTIr paired_devices.status FSM makes revoked strictly absorbing (revoked -> active impossible, #151) |
| 161 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.fsm_paired_device_active` | Machine-extracted go2lean IsPairedDeviceActive identifies active paired devices (#151) |
| 162 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.fsm_paired_device_terminal` | Machine-extracted go2lean IsTerminalPairedDeviceStatus identifies revoked as absorbing (#151) |
| 163 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.fsm_paired_device_transitions` | Machine-extracted go2lean CanTransitionPairedDeviceStatus allows only active -> revoked (#151) |
| 164 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.approval_session_token_guard` | Machine-extracted go2lean CanApproveWithSessionToken forbids session_token for high-risk or critical scopes (#151) |
| 165 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.approval_device_key_guard` | Machine-extracted go2lean CanApproveWithDeviceKey forbids device_key for high-risk or critical scopes (#151) |
| 166 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.approval_hardware_device_kind_guard` | Machine-extracted go2lean IsHardwareBiometricDeviceKind restricts hardware attestation to enrolled biometric_wearable/smartphone_pwa (#151) |
| 167 | `spec/LeanRein/ClientSurface.lean` | `LeanRein.ClientSurface.read_only_ceiling` | Client design: Ask and Plan only allow reads, and every task effect needs a core grant |
| 168 | `spec/LeanRein/ClientSurface.lean` | `LeanRein.ClientSurface.approval_bound` | Client design: Approval requires the current binding, a nonempty digest and a core grant |
| 169 | `spec/LeanRein/ClientSurface.lean` | `LeanRein.ClientSurface.override_requires_review` | Client design: Trust-core override requires fresh visual review with hardware assurance |
| 170 | `spec/LeanRein/ClientSurface.lean` | `LeanRein.ClientSurface.success_is_confirmed` | Client design: Only a completed snapshot of the selected project and run can signal success |
| 171 | `spec/LeanRein/ClientSurface.lean` | `LeanRein.ClientSurface.cancel_preserves_terminal` | Client design: A cancel request preserves all terminal states |
| 172 | `spec/LeanRein/ClientSurface.lean` | `LeanRein.ClientSurface.cursor_never_regresses` | Client design: Applying an event batch cannot decrease the session cursor |
| 173 | `spec/LeanRein/ClientSurface.lean` | `LeanRein.ClientSurface.replay_is_idempotent` | Client design: Reapplying the same event batch preserves the resulting cursor |
| 174 | `spec/LeanRein/Proofs/Policy.lean` | `LeanRein.Policy.CanResumeParkedRun.correct` | Resume only the exact approved request under agent control |
| 175 | `spec/LeanRein/Proofs/Policy.lean` | `LeanRein.Policy.CanRecordCanary.correct` | Only an admin may report a score within the basis point range |
| 176 | `spec/LeanRein/Proofs/Policy.lean` | `LeanRein.Policy.CanReturnToolArtifact.correct` | A successful read must match the committed length and digest |
| 177 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.isValidPeerConnectorSpec_refines` | Connector matrix agrees with the extracted Go policy |
| 178 | `spec/LeanRein/Proofs/Policy.lean` | `LeanRein.Policy.IsValidPeerConnectorSpec.correct` | Connector matrix satisfies the generated contract |
| 179 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.canPreparePeerDispatchEgress_refines` | Project egress and ownership agrees with the extracted Go policy |
| 180 | `spec/LeanRein/Proofs/Policy.lean` | `LeanRein.Policy.CanPreparePeerDispatchEgress.correct` | Project egress and ownership satisfies the generated contract |
| 181 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.canUpdatePeerDispatchEgress_refines` | Recovery with fixed bindings agrees with the extracted Go policy |
| 182 | `spec/LeanRein/Proofs/Policy.lean` | `LeanRein.Policy.CanUpdatePeerDispatchEgress.correct` | Recovery with fixed bindings satisfies the generated contract |
| 183 | `spec/LeanRein/Proofs/Policy.lean` | `LeanRein.Policy.peer_cloud_both_axes` | Cloud dispatch requires both egress grants |
| 184 | `spec/LeanRein/Proofs/Policy.lean` | `LeanRein.Policy.peer_disabled_denied` | Disabled connectors cannot prepare |
| 185 | `spec/LeanRein/Proofs/Policy.lean` | `LeanRein.Policy.peer_acp_requires_owner` | ACP requires an identified run and its owner |
| 186 | `spec/LeanRein/Proofs/Policy.lean` | `LeanRein.Policy.peer_update_preserves_binding` | Settlement cannot rebind an effect |
| 187 | `spec/LeanRein/Proofs/Policy.lean` | `LeanRein.Policy.peer_settlement_after_revocation` | Revocation blocks new sends but allows existing settlement |
| 188 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.canDecideApprovalRole_refines` | Approval human-role matrix agrees with the extracted Go policy (#167) |
| 189 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.approval_interactive_guard` | Machine-extracted go2lean CanAuthorizeApprovalInteractive enforces biometric/visual-diff/proof-length guards (#167) |
| 190 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.approval_delegated_guard` | Machine-extracted go2lean CanAuthorizeApprovalDelegated enforces delegated merge_policy & non-external taint guards (#167) |
| 191 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.canAuthorizeApprovalDelegated_refines` | Delegated approval policy matrix agrees with the extracted Go policy (#167) |
| 192 | `spec/LeanRein/Proofs/Policy.lean` | `LeanRein.Policy.approval_non_human_denied` | Non-human principals can never decide approvals (#167) |
| 193 | `spec/LeanRein/Proofs/Policy.lean` | `LeanRein.Policy.approval_protected_scope_requires_owner` | Protected scopes scm_merge, scm_release, trust_core_override always require a human owner (#167) |
| 194 | `spec/LeanRein/Proofs/Policy.lean` | `LeanRein.Policy.approval_high_risk_interactive_requires_biometric` | High-risk interactive approval requires hardware biometric assurance, biometric device, proof length, and valid challenge (#167) |
| 195 | `spec/LeanRein/Proofs/Policy.lean` | `LeanRein.Policy.approval_trust_core_requires_visual_diff` | trust_core_override approval always requires hardware_biometric_visual_diff and visual_diff_capable device (#167) |
| 196 | `spec/LeanRein/Proofs/Policy.lean` | `LeanRein.Policy.approval_delegated_release_forbids_external_taint` | Delegated scm_release approval strictly forbids external-tainted runs (#167) |
| 197 | `spec/LeanRein/LoopGuards.lean` | `LeanRein.LoopGuards.bounded_scan_measure_decreases` | Bounded scan termination measure strictly decreases on every allowed iteration (#169) |
| 198 | `spec/LeanRein/LoopGuards.lean` | `LeanRein.LoopGuards.bounded_scan_terminates` | Bounded scan guard returns false once visited reaches limit (#169) |
| 199 | `spec/LeanRein/LoopGuards.lean` | `LeanRein.LoopGuards.progress_scan_halts_on_overflow` | Progress-guarded scan halts immediately when int64 overflow is detected (#169) |
| 200 | `spec/LeanRein/LoopGuards.lean` | `LeanRein.LoopGuards.progress_scan_terminates_at_limit` | Progress-guarded scan halts once visited reaches limit (#169) |
| 201 | `spec/LeanRein/LoopGuards.lean` | `LeanRein.LoopGuards.retry_measure_decreases` | Bounded retry termination measure strictly decreases on every retry step (#169) |
| 202 | `spec/LeanRein/LoopGuards.lean` | `LeanRein.LoopGuards.retry_loop_terminates_at_cap` | Bounded retry loop halts once attempt reaches maxAttempts (#169) |
| 203 | `spec/LeanRein/LoopGuards.lean` | `LeanRein.LoopGuards.retry_loop_halts_non_retryable` | Bounded retry loop halts immediately on non-retryable outcomes (#169) |
| 204 | `spec/LeanRein/LoopGuards.lean` | `LeanRein.LoopGuards.stall_step_halts_after_warn_or_cliff` | Unified stall step classifier halts once stallHalt or post-warning stallWarn is reached (#128/#169) |
| 205 | `spec/LeanRein/ReplayAudit.lean` | `LeanRein.ReplayAudit.replay_compare_requires_fingerprint_match` | Pairwise replay comparison requires non-empty identical configuration fingerprints (#168) |
| 206 | `spec/LeanRein/ReplayAudit.lean` | `LeanRein.ReplayAudit.replay_compare_symmetric` | Replay config-fingerprint comparison gate is symmetric (#168) |
| 207 | `spec/LeanRein/ReplayAudit.lean` | `LeanRein.ReplayAudit.replay_decision_class_exclusive` | All 8 replay terminal decision classes are pairwise distinct (#168) |
| 208 | `spec/LeanRein/ReplayAudit.lean` | `LeanRein.ReplayAudit.replay_decision_class_closed` | ClassifyReplayDecision is total and closed over the 8 canonical terminal classes (#168) |
| 209 | `spec/LeanRein/ReplayAudit.lean` | `LeanRein.ReplayAudit.replay_metrics_independent` | Constructive proof that decision reproducibility, trajectory match, and evidence faithfulness are mutually independent (#168) |
| 210 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.loop_bounded_scan_guard` | Machine-extracted go2lean CanContinueBoundedScan refines bounded loop guard (#169) |
| 211 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.loop_progress_scan_guard` | Machine-extracted go2lean CanContinueProgressScan refines overflow-checked progress loop guard (#169) |
| 212 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.loop_retry_step_guard` | Machine-extracted go2lean CanRetryStep refines bounded retry loop guard (#169) |
| 213 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.replay_compare_fingerprint_guard` | Machine-extracted go2lean CanCompareReplayRuns refines config-fingerprint comparison gate (#168) |
| 214 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.replay_classify_decision_closed` | Machine-extracted go2lean ClassifyReplayDecision maps every input into the 8 closed terminal classes (#168) |
| 215 | `spec/LeanRein/Constants.lean` | `LeanRein.Constants.playbook_and_merge_policy_cliffs_sound` | Playbook risk cliffs (2500 < 7499 < 7500 < 8999 < 9500) and merge_policy diff/TTL limits (300, 2592000) are ordered and positive (#171) |
| 216 | `spec/LeanRein/Proofs/Policy.lean` | `LeanRein.Policy.pair_device_wearable_forbids_visual_diff` | biometric_wearable devices can never claim visual_diff_capable=true (#171) |
| 217 | `spec/LeanRein/Proofs/Policy.lean` | `LeanRein.Policy.owner_playbook_requires_human_owner_and_bio_cliff` | owner_playbooks require a human project owner, bounded risk <= 8999, and biometric=true for >= 2500 bps (#171) |
| 218 | `spec/LeanRein/Proofs/Policy.lean` | `LeanRein.Policy.merge_policy_forbids_trust_core_and_over_ttl` | merge_policies forbid touches_trust_core=true and TTL > 2592000s (#171) |
| 219 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.pair_device_guard` | Machine-extracted go2lean CanPairDevice enforces human-only and non-wearable visual_diff guard (#171) |
| 220 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.owner_playbook_guard` | Machine-extracted go2lean CanConfigureOwnerPlaybook enforces human owner and biometric risk cliff (#171) |
| 221 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.merge_policy_guard` | Machine-extracted go2lean CanConfigureMergePolicy enforces human owner, non-trust-core, diff>0, and <=30d TTL (#171) |
| 222 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.canPairDevice_refines` | CanPairDevice agrees identically with LeanRein.SSOTIr.canPairDeviceSpec on arbitrary Go strings (#171) |
| 223 | `spec/LeanRein/Proofs/Policy.lean` | `LeanRein.Policy.space_external_requires_both_egress_axes` | External space egress requires inference_egress=cloud_allowed and channel_connector_egress!=none (#174) |
| 224 | `spec/LeanRein/Proofs/Policy.lean` | `LeanRein.Policy.space_cloud_and_acp_forbid_worktree` | external_cloud principals and official_harness_acp peers can never join a space with workspace_worktree (#174) |
| 225 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.space_external_egress_guard` | Machine-extracted go2lean CanAllowExternalSpaceEgress enforces 2-axis external space egress (#174) |
| 226 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.space_join_member_guard` | Machine-extracted go2lean CanJoinSpaceMember enforces active membership, 2-axis egress, and worktree isolation (#174) |
| 227 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.canJoinSpaceMember_refines` | CanJoinSpaceMember agrees identically with LeanRein.SSOTIr.canJoinSpaceMemberSpec on arbitrary Go strings (#174) |
| 228 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.editor_changed_iff` | Nullable editor comparison equals Option inequality, including appointment and removal (#179) |
| 229 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.editor_epoch_increases` | A change of editor requires a strictly greater epoch (#179) |
| 230 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.editor_epoch_nondecreasing` | No editor update can decrease the epoch (#179) |
| 231 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.chain_editor_guard` | The extracted Go editor guard satisfies its generated specification (#179) |
| 232 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.canSetChainEditor_refines` | All Go editor decisions agree with the SSOT interpreter, including signed integer boundaries (#179) |
| 233 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.round_insert_iff` | Round creation requires the assigned chain editor, chain family and applicable family binding (#183) |
| 234 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.round_connector_priority` | A bound connector takes precedence over the recorded family (#183) |
| 235 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.round_recorded_fallback` | Without a connector the recorded family must match when present (#183) |
| 236 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.round_without_binding` | A matching editor and chain family suffice when neither binding exists (#183) |
| 237 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.round_immutable` | All updates of existing collaboration rounds are rejected (#183) |
| 238 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.verdict_guard` | The extracted Go verdict satisfies its contract |
| 239 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.verdict_refines` | Go verdicts refine the Lean decision |
| 240 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.verdict_requires_independent_reviewer` | Only independent reviewers with matching family and no blocking findings can approve |
| 241 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.signing_deadline` | Signing and consumption have distinct deadline rules |
| 242 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.collab_round_guard` | The extracted Go round guard satisfies its generated contract (#183) |
| 243 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.canWriteCollabRound_refines` | The extracted round decision agrees with the Lean interpreter for every input (#183) |
| 244 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.recheck_published_failures_only` | Only a failed download or hash mismatch stops a published release (#187) |
| 245 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.recheck_agrees_with_approval` | Every release recheck agrees with the release FSM and the original approval rule (#187) |
| 246 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.release_recheck_guard` | The extracted Go recheck guard satisfies its generated contract (#187) |
| 247 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.shouldYankRelease_refines` | The extracted Go recheck decision agrees with the Lean interpreter for all byte strings (#187) |
| 248 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.recheck_result_exact` | A release recheck changes both parent columns to yanked or preserves both (#187) |
| 249 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.release_recheck_result_guard` | The extracted Go recheck result guard satisfies its generated contract (#187) |
| 250 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.matchesReleaseRecheck_refines` | Go and Lean agree on both columns of every release recheck result (#187) |
| 251 | `spec/LeanRein/RelationalSqlSpec.lean` | `LeanRein.RelationalSqlSpec.keyset_pagination_complete_and_unique` | Keyset cursor pagination on ORDER BY updated_at DESC, id ASC reproduces the full sorted table with zero drops or duplicates (#175) |
| 252 | `spec/LeanRein/RelationalSqlSpec.lean` | `LeanRein.RelationalSqlSpec.keyset_missing_id_tiebreak_drops_rows` | Counterexample proof that omitting the id tie-breaker on equal updated_at timestamps drops rows (#175) |
| 253 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.finalized_total_guard` | A finalized total requires cursor exhaustion without arithmetic overflow (#189) |
| 254 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.finalized_total_complete` | The Go guard admits only the complete principal sum from one chain snapshot (#189) |
| 255 | `spec/LeanRein/StatementAbort.lean` | `LeanRein.StatementAbort.rejected_restores_statement` | A rejected cascade restores both stages and preserves earlier statements (#198) |
| 256 | `spec/LeanRein/StatementAbort.lean` | `LeanRein.StatementAbort.allowed_writes_both` | A permitted cascade updates both stages (#198) |
| 257 | `spec/LeanRein/StatementAbort.lean` | `LeanRein.StatementAbort.rejected_can_continue` | The transaction can accept a later statement and commit after a rejection (#198) |
| 258 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.publication_timestamp_permanent` | Every permitted update preserves the first publication time and the receipt freeze (#199) |
| 259 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.first_publication_requires_stamp` | The first publication and its timestamp must be recorded together (#199) |
| 260 | `spec/LeanRein/SSOTIr.lean` | `LeanRein.SSOTIr.withdrawn_receipts_follow_history` | After withdrawal the publication timestamp distinguishes published releases from abandoned drafts (#199) |
| 261 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.release_receipts_guard` | The extracted Go receipt guard satisfies its generated contract (#199) |
| 262 | `spec/LeanRein/Bridge/Policy.lean` | `LeanRein.Bridge.releaseReceiptsFrozen_refines` | Go and Lean agree on receipt protection for all stage strings and timestamp flags (#199) |
| 263 | `spec/LeanRein/StatefulConformance.lean` | `LeanRein.StatefulConformance.lease_single_winner` | Strict lease expiry and exclusion at acquisition |
| 264 | `spec/LeanRein/StatefulConformance.lean` | `LeanRein.StatefulConformance.recover_retry_idempotent` | Recovery fences a second retry on the same effect key |
