# Admission, protocol replay and release evidence

Baseline for issues #228–#232 is `69c354866c6842a130ebf83842a474dd6e3d5bf0`. Run `lake build` in `spec` first, then run the commands below from the repository root.

## MCP admission (#228)

`ProtocolComposition.SOPOK` describes the local pre-dispatch decision. Each handler, including a retry, must call admission before doing any work. Both transports use the same six registrations. Stdio takes its principal from the launcher. HTTP takes its principal from the authenticated SDK request. A missing identity fails closed. Embedders should use `AuthenticatedHTTP` or `ServeStdioAs`.

| Operation | Rule and source |
|---|---|
| All six tools | Check current project membership in SQLite. Owners, admins and members may write. Reviewers may read. Demotion to viewer or revocation removes confidential MCP and stream access (#232). |
| consult_peer | Apply the #221 token limit and the #95 external run binding. A supplied run must exist in this project (#110). Auto routing rechecks the selected destination before dispatch. |
| run_cross_family_review | Require write authority before creating the round. The existing quorum and dispatch rules still apply. |
| start_scheduled_task | Require write authority and bounded canonical parameters (#221). The transaction checks the stored automation, slot, parameter digest and session key before insertion. |
| list_models_and_quota | Require read authority before querying quota or probing a peer. |
| get_run_status and collect_run_result | Require a project run. Collection also binds the claimed principal to the caller and rechecks membership with the result in one SQL statement (#221). |

The store appends a `tool_call` span with authenticated identity, project, tool and six bits in low-to-high order (member, writer, order, write required, bounded, bound). A log failure blocks dispatch. Only a local run found in the project is recorded. Admission describes the precondition. Argument syntax, consent, egress, budgets, provider failure and scheduling conflicts can still stop the call. The harness appends decisions and reads its own run, membership and schedule records. It assumes trusted database writers. The journal cannot establish provider behavior or resist arbitrary database edits.

| Claim | Evidence |
|---|---|
| Exact admission for the projected facts | Lean `guard_exact` proves both implications. Elaboration evaluates all 64 combinations to generate the Go table. |
| Go implementation, extraction of facts and routes | `go test ./internal/mcp -run SOP -v` checks 3 allow and 61 deny rows (including unreachable combinations), the registration and handler AST, and twice exercises each of missing run, token overflow and unauthorized scheduling with zero effects. |
| Transport and integration behavior | `python3 ci/check_stateful_conformance.py` requires the compiled oracle and kills an actual scheduler bypass and a REST taint bypass via Go overlays. The AST check covers this broker package. It does not certify arbitrary client programs. |

## Shared-store replay (#232)

`compose-trace-batch` takes one comma-separated trace per line. Each step returns a decision and an injective integer fingerprint of the projected state. The low four bits are external taint, confidential membership, cloud access and approval consumption. The key contributes 0 (free), 16 (REST) or 32 (MCP). A changed-parameter action models a conflict with a previously bound slot. The Go test observes SQLite after each action and checks the number of effects and key owners separately.

- Lean proves that revoked reads, external-taint delegation and taint lowering fail, an approval cannot be spent twice, the key cannot cross bindings, and each step preserves irreversible facts.
- Eight deterministic traces cover 124 steps and all 16 low-bit buckets. The member uses a live Streamable HTTP session, a local simulated model and SSE resume. The owner uses REST. The project has no REST endpoint for role changes, so the environment updates membership directly in SQLite. The egress restriction uses REST. An explicit human approval for an independent operation remains distinct from automatic playbook delegation.
- Only REST accepts an approval for outbox dispatch. The MCP probe submits an unsupported approval argument and checks that it creates no fire. The two run creation paths share a session key and reject collisions in either order. The compiled binary test also interleaves stdio scheduling, REST and SSE.
- The tests cover ordered actions with a single relevant run, approval and key. They do not prove all concurrent interleavings or cancel bytes already sent before revocation.

For a launch-time check, replay the first trace and the full 500-trace seed-133 batch from `check_500_stateful_traces` through the baseline and candidate `trace-batch` binaries in ABBA order. After one warm-up each, 12 blocks gave median wall times of 19.81 and 19.79 ms (one trace), 21.68 and 21.84 ms (500). With other gates running, the same comparison gave 20.36 and 20.64 ms, 25.26 and 25.73 ms. Outputs matched byte for byte. These are local observations, including process startup. A small slowdown cannot be ruled out.

## Release bundle promotion (#229)

`bash scripts/release_verified.sh <tag>` prepares five clean-tag binaries in an isolated clone. The external effect in this pilot is copying the bundle into the local distribution area. No remote upload is performed. A fresh `dist/release_<tag>.jsonl` records each step.

| Record | Evidence |
|---|---|
| proposed | Tag, commit and destination |
| admitted | Clean build metadata, expected digests and exact seven-file inventory |
| dispatched | Unique staging directory selected before copying |
| externally_verified | Reopened staged files, observed digests and a receipt for the expected match |
| reconciled | Independent second read and provenance check by the clean-tag gate, bound to the receipt |
| promoted | Atomic directory rename completed, with gate and receipt recorded |

The command assumes exclusive control of the release directory. It refuses an existing journal or destination. On failure inspect the last entry, expected and observed hashes, missing or differing names, staging and destination before any manual recovery. A crash between rename and logging can leave an ambiguous result. Preserve the evidence and resolve it manually. No step retries a write automatically.

`python3 tests/release_effect_test.py` covers success, corrupt copy, timeout, later alteration, existing output and repeat attempts. Measured additional work per successful bundle is seven file copies, 21 file digest passes (three per file), six journal flushes with fsync and one directory rename. The process uses zero model tokens. A local replay with v2.0.2 also produced the six records for five targets.

## Data regressions (#230, #231)

`python3 tests/sqlite_adversarial_test.py` and `python3 ci/check_guard_mutation.py` cover first scrub, inserts, later rewrites and FTS cleanup. Run `go test ./internal/store -run TestSnapshotMigration` for pinned historical triggers and repair, and `go test ./internal/session -run Fork` for NULL, empty and punctuation-bearing identifiers. The relational batch checks both ranks and capped ancestor rows.

## Persisted decisions and SQL boundaries (#234–237)

Run these checks from the repository root after building the Lean project.

```sh
(cd spec && lake build && lake exe leanrein-gen --check-store ../internal/store/store_bindings.go)
python3 scripts/check_policy_wiring.py
python3 ci/check_sql_sibling_profiles.py --self-test
python3 ci/check_stateful_conformance.py
python3 scripts/verify_issue_close.py --check-red-on-base 236
```

**Admission.** The Lean fact layout generates the Go encoder and indexes the decision table. The same integer is stored in the span. The oracle enumerates all 64 masks. A writer is a member, so only 48 rows can be produced by the store. Swapping the last two inputs must fail the read-back check even if the decision is unchanged.

**Settlement.** Reserved and refunded rows have zero paid. Ordinary settlements allow partial payment. An unknown outcome consumes the full reservation. SQLite enforces integer amounts on both insert and update. Migration checks the old guard pair and the existing rows in the upgrade path. If a row violates the new predicate, opening the store fails before replacing the triggers. Preserve the database and reconcile the reservation against billing evidence before retrying. The migration never infers a payment.

**Histories.** The test enables WAL explicitly and reserves four units. Eight pinned client connections compete on one file. A blocker forces at least one busy retry per client. Four clients apply one unit each, two renew a lease and two consume approvals. A test overlay moves the ledger reads ahead of the writer lock. Gate 3 requires the resulting balance of one and a cycle. A build failure or an unused overlay fails the gate.

Each line for `leanrein-oracle isolation-batch` is an array of up to 32 transactions. Committed entries contain `[start, finish, retries, writeKey, writeVersion, readKey, readVersion, ...]`. The last field can have alternatives. The oracle considers up to 128 combinations for the whole history. Aborts contain only the first three fields. Logical timestamps order nonoverlapping intervals. Busy retries are inside the interval. Version zero is initial, and a same-key increment advances by one. A feasible observation must have a serial order consistent with the dependency edges. The proof establishes the graph criterion. These traces cover single-read, single-write observations and do not model every server transaction.

**SQL profiles.** The inventory groups Go SQL literals and schema statements by relation, operation and columns. SQLite EXPLAIN checks the actual trigger programs for ledger and share writes. In-memory probes exercise shared triggers, including the update arm of an upsert. The production ancestry CTE is run with both NULL and an empty parent ID. Dynamic SQL built at runtime is outside this inventory. Gate 3 counts only pairs with matching Lean and SQLite outcomes that change on both sides. The required score is 26/26 across the share boundary, parent identity, ledger acceptance and persisted effects. Independent checks cover FTS deletion and statement rollback. The ABBA timings measure audit overhead only.
