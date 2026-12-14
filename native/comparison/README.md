# Go v1 and Lean v2 behavior comparison

The runner checks request dispatch, streaming, accounting, cancellation and process
recovery. It uses an isolated project for each case and a loopback HTTP provider.
The provider supplies synthetic tokens and prices. These results describe control
flow and accounting only. They do not measure model quality, latency or throughput.

## Run from the repository root

Use a Git clone containing commit `567d108`, Python 3.11+ with SQLite,
the Go toolchain in `go.mod` and a built native executable. Install the dependencies for that executable as described in the
[native build instructions](../README.md). Populate the Go module cache once
with `go mod download` in a connected build environment. The comparison itself
builds offline with the existing `go.sum`, `-mod=readonly` and `CGO_ENABLED=0`.

```sh
python3 native/comparison/compare.py --lean-bin native/.lake/build/bin/leanrein \
  --output /tmp/leanrein-comparison.json
```

* `--go-only` runs the Go reference without the Lean executable.
* `--include-release` reads **both** Go controls directly from local Git objects,
  so later edits to the checkout do not change either control. It requires
  history containing `567d108` and the `v1.19.0` release commit
  `acab75b1d9db4ea5f10b745deadda014dd4f9eae`. All seven Go case reports must agree.
  For GitHub Actions, use a full history checkout (`fetch-depth: 0`) with this flag.
* Without `--output`, the JSON goes to stdout. Progress goes to stderr.
  An unexpected response, accounting mismatch or timeout exits nonzero.

The default Go reference is an exported source tree matching
`567d108f6818301a1cb3d824bc58764d82e311f9`. Its API still reports `1.19.0`.
It includes later changes to egress checks, schema guards and bounded scans.
Both modes read pinned objects from local Git history, even after the legacy
service changes. A missing commit stops the comparison without a network fetch.
The runner requires the Go source, module files and embedded assets to match the
pinned SHA-256. The digest covers sorted relative filenames, each followed
by a NUL and the binary SHA-256 of its contents. Both modes run `go mod verify`
offline and add [a test host](go_control.go.txt) in the private directory.
The host configures one loopback peer, the test budget and the store clock.
The runner copies the Lean executable once so every restart uses the same build.
The executable copies, project databases and throwaway credentials stay outside the
checkout. The report includes the host architecture and executable hashes.

## What the cases check

Each provider receives `Return OK` for `fixture-v1` with a 16-token limit.
The fixture sends the first `O`, then waits for the runner. Go receives a
partial JSON string. Lean receives a complete SSE delta. The final `K`, seven
input tokens, two output tokens and any price stay behind this barrier.
The test observes provider disconnects through TCP EOF or reset.

Amounts below are in micro-USD. A call reserves 100 against a limit of 150,
except in the denial case. No real model or account is used.

| Case | Go v1 | Lean v2 |
| --- | --- | --- |
| Success | Returns `OK`, settles 42, then the host records the reply and completes the run | Streams `O` before release, then `K`, settles 42 and completes the run |
| Explicit zero | Settles 0 | Settles 0 |
| Omitted cost | The MCP result reports 0, the ledger charges the reserved 100 | With no token prices configured, keeps 100 until reconciliation |
| Overrun | For a bill of 201, charges 100 and records the excess 101 in the effect receipt | Charges 201, reports 51 over the budget limit and 0 available |
| Limit of 99 | Rejects dispatch and records a failed effect. The host reports budget exhaustion | Rejects the run without creating a history entry |
| Cancel after the first fragment | Keeps the model request open, settles the late bill of 42 and stays cancelled | Closes the request before usage arrives, keeps the partial text and holds 100 |
| SIGKILL after the first fragment | Immediate reopen preserves the running state and the reservation. Advancing the store clock by 600 seconds triggers stale recovery and charges 100 | Reopen marks the run interrupted and holds 100 |

The Go path uses the authenticated HTTP API and its MCP `consult_peer` tool.
Creating a run, calling a peer, appending a session event and stepping the run
are separate host actions. The v1 session SSE endpoint replays persisted events
through a watermark. MCP Streamable HTTP carries the tool result, without
incremental model text. The runner cross-checks v1 API totals against read-only
SQLite queries. The clock advance exercises the existing 120-second effect lease
and 300-second run timeout without editing the database.

The Lean path uses the executable's v2 API. The same SSE connection spans the
provider barrier. Restart checks cover durable run identity, replay from
`Last-Event-ID` and provider call counts. The runner reconciles uncertain charges
with a synthetic operator receipt for 42. It checks rejection of a regular API
credential, exact receipt replay, conflicting receipt rejection and persistence
after another restart. Closing a model connection alone gives no evidence that
an upstream provider waived a charge.
