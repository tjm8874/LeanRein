"""Exercise the Lean executable strictly through its authenticated v2 HTTP API."""
from contextlib import contextmanager

from scenario import (API, COST, GENERATED, INPUT, LIMIT, LOW_LIMIT, MAX_TOKENS, MODEL,
                      OUTPUT, PROMPT, RESERVE, WAIT, child, crash, equal, events, provider, require)

PREFIX = "/api/v2"
CREATE = {"idempotency_key": "one", "prompt": PROMPT}


@contextmanager
def launch(binary, state, fixture, cap):
    command = [binary, "serve", "--state", state, "--port", "0", "--provider-port",
               str(fixture.server_port), "--model", MODEL, "--budget-micro-usd", str(cap),
               "--reserve-micro-usd", str(RESERVE), "--max-tokens", str(MAX_TOKENS)]
    with child(command, state) as (proc, line):
        prefix = "LISTEN 127.0.0.1:"
        require(line.startswith(prefix), "missing v2 LISTEN banner")
        token = (state / "api.token").read_text().strip()
        require(token, "no v2 API token")
        yield proc, API(int(line[len(prefix):]), token, PREFIX)


def budget(api, reserve, spent, cap=LIMIT):
    info = api.call("/budget")
    fields = ("limit_micro_usd", "reserved_micro_usd", "spent_micro_usd", "available_micro_usd",
              "over_limit_micro_usd")
    remaining = cap - reserve - spent
    expected = (cap, reserve, spent, max(0, remaining), max(0, -remaining))
    equal(tuple(info[k] for k in fields), expected, "v2 aggregate budget")
    return {k: info[k] for k in fields}


def snapshot(api, path, status, text, billing, reserved, spent, operator=False):
    run = api.call(path)
    fields = ("status", "text", "billing_state", "reserved_micro_usd", "spent_micro_usd")
    equal(tuple(run[k] for k in fields), (status, text, billing, reserved, spent),
          "v2 persisted run")
    info = budget(api, reserved, spent)
    call, = run["calls"]
    method = {"reserved": "", "reconcile_required": "unknown",
              "settled": "operator" if operator else "provider"}[billing]
    equal(call["method"], method, "v2 settlement method")
    phase = "dispatched" if status == "running" else billing
    equal((call["phase"], call["estimate_micro_usd"], call["reserved_micro_usd"],
           call["spent_micro_usd"]), (phase, RESERVE, reserved, spent), "v2 per-call ledger")
    if status == "completed":
        fields += ("input_tokens", "output_tokens")
        equal((run["input_tokens"], run["output_tokens"]), (INPUT, GENERATED), "v2 tokens")
    return {**{k: run[k] for k in fields}, "method": call["method"],
            "over_limit_micro_usd": info["over_limit_micro_usd"]}


def reconcile(api, state, path, status, text):
    receipt = dict(cost_micro_usd=COST, reference="receipt-001")
    route = path + "/reconcile"
    api.call(route, receipt, 403)
    snapshot(api, path, status, text, "reconcile_required", RESERVE, 0)
    operator = API(api.port, (state / "operator.token").read_text().strip(), PREFIX)
    operator.call(route, receipt)
    operator.call(route, receipt)
    operator.call(route, {**receipt, "cost_micro_usd": COST + 1}, 409)
    settled = snapshot(api, path, status, text, "settled", 0, COST, operator=True)
    equal(api.call(path)["calls"][0]["reference"], receipt["reference"], "operator reference")
    return settled


def verify_events(frames, output, status):
    names = [e["event"] for e in frames]
    equal(names, ["queued", "running"] + ["delta"] * len(output) + ["terminal"],
          "v2 lifecycle including exactly one terminal")
    equal([int(e["id"]) for e in frames], list(range(1, len(frames) + 1)), "v2 SSE ids")
    equal([e["data"]["text"] for e in frames if e["event"] == "delta"], list(output),
          "v2 observed token order")
    reason = {"completed": "", "cancelled": "client_cancelled",
              "interrupted": "service_restarted"}[status]
    terminal = frames[-1]["data"]
    equal((terminal["status"], terminal["reason"]), (status, reason), "v2 SSE terminal")
    return names


def scenario(binary, state, mode):
    cap = LOW_LIMIT if mode == "denied" else LIMIT
    report = {}
    with provider(True, mode) as fixture:
        with launch(binary, state, fixture, cap) as (proc, api):
            if mode == "denied":
                denial = api.call("/runs", CREATE, 409)
                equal(denial["error"], "budget_exhausted", "v2 budget denial")
                equal(api.call("/runs")["runs"], [], "v2 denied run history")
                report["budget"] = budget(api, 0, 0, cap)
                equal(len(fixture.calls), 0, "denied v2 provider calls")
                return {**report, "provider_calls": len(fixture.calls)}
            run_id = api.call("/runs", CREATE, 202)["run_id"]
            path = f"/runs/{run_id}"
            require(fixture.first.wait(WAIT), "v2 did not dispatch")
            if fixture.errors:
                raise fixture.errors[0]
            # Keep the same HTTP response open across the fixture barrier.
            with api.open(path + "/events", Accept="text/event-stream") as res:
                stream, frames = events(res), []
                for item in stream:
                    frames.append(item)
                    if item["event"] == "delta":
                        break
                require(frames, "live v2 SSE had no frames")
                equal(frames[-1]["event"], "delta", "live v2 SSE")
                equal(frames[-1]["data"]["text"], "O", "v2 first delta")
                require(not fixture.release.is_set(), "fixture released before first delta")
                report["in_flight"] = snapshot(api, path, "running", "O", "reserved", RESERVE, 0)
                report["in_flight_events"] = [e["event"] for e in frames]
                cursor = frames[-1]["id"]
                if mode == "crash":
                    crash(proc, fixture)
                    status, text = "interrupted", "O"
                elif mode == "cancel":
                    require(not fixture.disconnected.is_set(), "v2 provider already closed")
                    cancelled = api.call(path + "/cancel", {})
                    equal((cancelled["run_id"], cancelled["status"], cancelled["reason"]),
                          (run_id, "cancelled", "client_cancelled"), "v2 cancel result")
                    equal(api.call(path + "/cancel", {}), cancelled, "v2 duplicate cancel")
                    require(fixture.disconnected.wait(WAIT), "cancel did not close provider")
                    report["upstream_closed_before_usage"] = fixture.disconnected.is_set()
                    status, text = "cancelled", "O"
                else:
                    fixture.release.set()
                    status, text = "completed", OUTPUT
                if mode != "crash":
                    frames.extend(stream)
                    report["events"] = verify_events(frames, text, status)
            uncertain = mode in ("cancel", "crash", "missing_cost")
            final = (status, text, "reconcile_required", RESERVE, 0) if uncertain else (
                status, text, "settled", 0, fixture.cost)
            if mode != "crash":
                report["final"] = snapshot(api, path, *final)
        with launch(binary, state, fixture, cap) as (_, api):
            report["restart"] = snapshot(api, path, *final)
            duplicate = api.call("/runs", CREATE)
            equal(duplicate["run_id"], run_id, "v2 durable idempotency")
            equal(duplicate, api.call(path), "v2 idempotent response")
            conflict = api.call("/runs", {**CREATE, "prompt": "mismatch"}, 409)
            equal(conflict["error"], "idempotency_conflict", "v2 conflicting request")
            with api.open(path + "/events", Accept="text/event-stream") as res:
                replay = list(events(res))
            report["replay"] = verify_events(replay, text, status)
            equal(replay[:len(frames)], frames, "persisted v2 live frames")
            with api.open(path + "/events", Accept="text/event-stream",
                          **{"Last-Event-ID": cursor}) as res:
                equal(list(events(res)), [e for e in replay if int(e["id"]) > int(cursor)],
                      "v2 SSE resume")
            with api.open(path + "/events", Accept="text/event-stream",
                          **{"Last-Event-ID": replay[-1]["id"]}) as res:
                equal(list(events(res)), [], "v2 resume after terminal")
            if uncertain:
                report["operator_reconciled"] = reconcile(api, state, path, status, text)
        if uncertain:
            with launch(binary, state, fixture, cap) as (_, api):
                equal(snapshot(api, path, status, text, "settled", 0, COST, operator=True),
                      report["operator_reconciled"], "v2 reconciliation after second restart")
        equal(len(fixture.calls), 1, "v2 provider calls including restart")
        return {**report, "provider_calls": len(fixture.calls)}
