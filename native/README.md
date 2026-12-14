# LeanRein v2.0.2

[日本語](README.ja.md) · [OpenAPI 3.1](openapi.v2.json) · [Linux amd64 release](https://github.com/tjm8874/LeanRein/releases/tag/v2.0.2) · [Dependencies and evidence](DEPENDENCIES.md)

Start a model run from an application, stream its output, cancel work and recover accounting across restarts. The service runs as a single native executable. Lean 4 implements the application, HTTP server, outbound client, policy and tool loop. LeanSQLite provides the SQLite C binding.

**Compatibility.** v2 uses a separate state directory and API. Keep [Go v1.19.0](https://github.com/tjm8874/LeanRein/releases/tag/v1.19.0) for the legacy 72 operations, GUI, MCP endpoint, v1 database and provider-specific adapters. Both versions can run on different ports with separate data.

**Upgrading from v2.0.1.** The database format is unchanged. Stop the service and back up its state directory before replacing the executable. If you previously configured token rates, check rate-based settlements against provider records. This release leaves earlier settlements unchanged.

**Upgrading from v2.0.0.** Stop the service and back up the entire state directory. The first start migrates the database to revision 2 and initializes the spending and reservation totals from the call history. Each write updates the totals in the same transaction. Startup checks them against the full history. The old executable cannot open the upgraded database. Rolling back requires the original backup and separate reconciliation of any subsequent charges.

## Start on Linux amd64

Run an OpenAI-compatible service on the same host or VM. It must accept `POST /v1/chat/completions` with `stream: true` and `stream_options.include_usage: true`. Set the model and port to match your provider. The example uses port 8081 and the alias `local-model`. No weights are bundled.

```sh
set -eu
umask 077
base=https://github.com/tjm8874/LeanRein/releases/download/v2.0.2
file=leanrein-v2.0.2-linux-amd64.tar.gz
curl -fLO "$base/$file"
curl -fLO "$base/SHA256SUMS.txt"
grep -F "  $file" SHA256SUMS.txt | sha256sum --check -
mkdir leanrein-v2
tar -xzf "$file" -C leanrein-v2
cd leanrein-v2
./leanrein version
./leanrein serve --state "$HOME/leanrein-v2-state" --port 8080 \
  --provider-port 8081 --model local-model \
  --budget-micro-usd 1000000 --reserve-micro-usd 10000
```

Wait for `LISTEN 127.0.0.1:8080`. An ephemeral listener with `--port 0` prints the selected port. Both endpoints use IPv4 loopback. A trusted local gateway can handle remote routing, credentials and TLS when cloud access is needed. Pass a local provider bearer credential in `LEANREIN_PROVIDER_TOKEN` only if required. Model prompts cannot select a destination.

When creating a new state directory, run `sync -f "$HOME/leanrein-v2-state"` in another terminal after the service starts and confirm success before the first request. Use the actual state path. An abrupt VM reset during initial setup can otherwise lose credential files.

Use a dedicated empty directory or a new leaf in a trusted parent. The service sets directory permissions to 0700, creates separate `api.token` and `operator.token` files with mode 0600 and takes an exclusive process lock. Isolate each tenant with a separate service, data directory and OS account or VM. Keep application clients away from the state directory. Give each client only the credential for its role.

## Submit a request and follow events

From another terminal, use `curl` and `jq`. The commands pass the authorization header through standard input.

```sh
state="$HOME/leanrein-v2-state"
url=http://127.0.0.1:8080/api/v2
rein_api() {
  printf 'Authorization: Bearer %s\n' "$(cat "$state/api.token")" |
    curl -fsS -H @- "$@"
}
rein_api "$url"
id=$(rein_api -H 'Content-Type: application/json' \
  --data '{"idempotency_key":"example-1","prompt":"Look up the delivery date.","context":{"delivery":"December 20"}}' \
  "$url/runs" | jq -er .run_id)
rein_api -N "$url/runs/$id/events"
rein_api "$url/runs/$id"
rein_api "$url/budget"
```

One key identifies one request within a state directory. Creation returns HTTP 202 and an exact replay returns the current run with HTTP 200. Reusing a key with a different prompt or context returns 409. The caller can safely retry the same creation request after losing its connection. Use a new key to start new work.

Supplying `context` enables a read-only tool called `lookup_context`. The model sees the list of available keys and may request a value from this run. Only include data that the model is allowed to see. The tool has no access to other runs, files, processes, SQL or arbitrary URLs. Each subsequent call requires another reservation.

| HTTP operation | Result |
| --- | --- |
| `GET /healthz` | Public version check |
| `GET /api/v2` | Model, limits, configured rates and available tools |
| `GET /api/v2/budget` | Cumulative spend, holds, available balance and debt |
| `GET /api/v2/runs` | Up to 100 summaries, newest first. Supply `?before=` with the returned `next_before` for older runs |
| `POST /api/v2/runs` | Reserve the first call and start execution |
| `GET /api/v2/runs/{id}` | Committed text, status, reason, token totals and individual calls |
| `GET /api/v2/runs/{id}/events` | Durable history followed by live server-sent events |
| `POST /api/v2/runs/{id}/cancel` | Send `{}`. Terminal runs retain their outcome |
| `POST /api/v2/runs/{id}/reconcile` | Operator-only settlement of an uncertain bill |

Each SSE event has a per-run integer ID, event type and JSON data. Append `delta.text` in order, preserving whitespace. Each step emits `queued` and `running`, and a successful lookup emits `tool` before the next step. The `terminal` event ends the stream. Resume after the last observed event ID, for example with `rein_api -N -H 'Last-Event-ID: 2' "$url/runs/$id/events"`. Disconnecting leaves the run active. To cancel, use `rein_api -H 'Content-Type: application/json' --data '{}' "$url/runs/$id/cancel"`.

## Account for interruption and cost

The budget covers the lifetime of the state directory. A microdollar is one millionth of a US dollar. The example reserves 0.01 USD per call under a 1 USD limit. Admission requires a positive estimate and `spent + held + estimate ≤ limit`. Actual bills can exceed the estimate. The ledger records the full supported charge, floors available funds at zero and reports the excess. Provider-side limits remain important.

- The service accepts a coherent final `usage` with integer `prompt_tokens` and `completion_tokens`. It reads integer `cost_micro_usd` or decimal `cost` in USD, rounded to the nearest microdollar with ties up. Both fields must agree if supplied. An explicit zero is known.
- When only token counts are returned, supply both `--input-micro-usd-per-ktok` and `--output-micro-usd-per-ktok` to enable configured pricing. The service rounds the combined cost up once per call. Set both rates to zero only for a confirmed free service. Without a supported bill or a configured calculation, the reservation stays open. A completed answer can have an unresolved bill.
- A decrease between explicitly reported cumulative costs within one response causes `invalid_usage` and leaves the reservation pending, even across unpriced usage records. An earlier partial price never serves as a missing final bill.
- If the final usage omits the amount, a rounded rate calculation below the last explicit cumulative amount for that call leaves the reservation pending. For example, after a report of 100 microdollars, a calculation of 99 requires reconciliation. A calculation of 100 or more settles at the calculated amount.
- A known failure before send releases the hold. At restart, unfinished work becomes `interrupted`. Queued calls are refunded and possibly dispatched work keeps the original estimate until its cost is established. Partial text stays readable. Nothing is automatically resent. Cancellation stops new steps and requests connection closure. Pending OS writes may still finish. Neither disconnect nor cancellation proves the provider stopped billing.
- Inspect `rein_api "$url/runs?pending=1"`. After verifying a receipt, replace the example amount, run ID and reference below. Only the operator credential can perform this operation. Give it to a separate operator, never to the model.

```sh
printf 'Authorization: Bearer %s\n' "$(cat "$state/operator.token")" |
  curl -fsS -H @- -H 'Content-Type: application/json' \
  --data '{"cost_micro_usd":42,"reference":"receipt-001"}' "$url/runs/$id/reconcile"
```

An identical receipt is idempotent. A conflicting amount, a reused reference or a settled provider bill returns 409. On `settlement_in_progress`, wait until the worker exits and reread the run. Store only non-sensitive receipt identifiers.

### Operational limits

| Option | Default | Range |
| --- | ---: | ---: |
| `--max-active` | 4 | 1–16 simultaneous runs |
| `--max-steps` | 4 | 1–8 model calls per run |
| `--max-tokens` | 512 | 1–1,048,576 per call |
| `--timeout-ms` | 120000 | 1–3,600,000 per call |
| `--budget-micro-usd`, `--reserve-micro-usd` | required | 1–1,000,000,000,000 each |

The JSON request limit is 128 KiB, including up to 32 KiB of UTF-8 prompt text. Output is bounded to 4 MiB and 32,768 fragments per run. Model requests are bounded to 4 MiB, response bodies to 8 MiB, SSE records to 512 KiB and each tool argument string to 64 KiB. At most 16 tool calls are accepted per reply. The service keeps at most 32 active or pending provider operations. Oversized or inconsistent bills remain unresolved.

State includes plaintext prompts, context, output and local credentials. Protect the entire directory. Stop the process before copying it for backup, including SQLite WAL files. On missing or damaged state, restore a consistent backup and check outstanding bills. Starting with a new empty directory creates a new budget and idempotency history. A process crash during first initialization may require a new empty directory after confirming that no requests were accepted.

## Reproduce the build

Use the v2.0.2 source tree with Python 3.11+, Git, elan and Lean 4.36.0. A normal build needs one pinned dependency. Run from the repository root.

```sh
elan toolchain install leanprover/lean4:v4.36.0
python3 -B native/bootstrap.py
(cd native && lake build leanrein)
native/.lake/build/bin/leanrein check-budget 150 42 8 100
```

For release verification, use a full Git clone containing the v1.19.0 and 567d108 commits and the Go version in `go.mod`. The verifier builds the application in an isolated source copy. It checks the actual binary against the receipt before and after running the tests.

```sh
work=$(mktemp -d)
git clone --depth 1 --branch v0.21.0 https://github.com/tjm8874/lean-verified-factory.git "$work/factory"
go mod download
python3 -B native/verify.py --factory "$work/factory" --out "$work/verified"
```

[Comparison methodology](https://github.com/tjm8874/LeanRein/blob/v2.0.2/native/comparison/README.md) explains the deterministic loopback scenarios. To additionally exercise an installed CPU-capable `llama-server` with a local instruction model, run the following from the same shell. Use a model that can respond to `Return OK` within 16 tokens. The driver compares token counts and reports both raw strings. The Go control trims whitespace. Billing uses test prices. No weights or external credentials are needed by CI.

```sh
python3 -B native/test_runtime/live.py --server "$(command -v llama-server)" \
  --gguf "$MODEL_FILE" --lean-bin "$work/verified/checked/bin/leanrein"
```

[Report a problem](https://github.com/tjm8874/LeanRein/issues) with version, platform, status, reason and a synthetic reproducer. Omit tokens, actual state files and private prompts.
