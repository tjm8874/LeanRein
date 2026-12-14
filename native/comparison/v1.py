"""Drive the authenticated v1 API and its actual MCP Streamable HTTP endpoint."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
import http.client
import json
import sqlite3
import time
from urllib.parse import urlsplit

from scenario import (API, COST_CASES, GENERATED, INPUT, LIMIT, LOW_LIMIT, MAX_TOKENS, MODEL,
                      OUTPUT, PROMPT, RESERVE, WAIT, child, crash, equal, events, provider, require)

SESSION = "/sessions/sess-default"
RUN = "/runs/one"
CREATE = {"run_id": "one", "idempotency_key": "one", "prompt": PROMPT}


@contextmanager
def launch(binary, state, fixture, cap, epoch):
    command = [binary, str(fixture.server_port), str(cap), str(RESERVE), str(epoch)]
    with child(command, state) as (proc, line):
        hello = json.loads(line)
        address = urlsplit(hello["url"])
        equal(address.hostname, "127.0.0.1", "v1 host")
        api = API(address.port, hello["token"], "/api/v1")
        equal(api.call("/health")["version"], "1.19.0", "v1 version")
        yield proc, api


def consult(api):
    headers = {"Accept": "application/json, text/event-stream",
               "MCP-Protocol-Version": "2025-06-18"}

    def rpc(method, params, request_id):
        packet = dict(jsonrpc="2.0", method=method, params=params)
        if request_id is not None:
            packet["id"] = request_id
        with api.open("/mcp", packet, 202 if request_id is None else 200, **headers) as res:
            if request_id is None:
                res.read()
                return
            if method == "initialize":
                headers["Mcp-Session-Id"] = res.headers["Mcp-Session-Id"]
            if res.headers.get_content_type() == "text/event-stream":
                payload, = [e["data"] for e in events(res)]
            else:
                payload = json.load(res)
            equal(payload.get("id"), request_id, method)
            require("result" in payload, f"{method}: {payload}")
            return payload["result"]

    rpc("initialize", dict(protocolVersion=headers["MCP-Protocol-Version"], capabilities={},
                           clientInfo=dict(name="comparison", version="1")), 1)
    rpc("notifications/initialized", {}, None)
    args = dict(peer="local-qwen4", run_id="one", model=MODEL, prompt=PROMPT,
                max_tokens=MAX_TOKENS)
    result = rpc("tools/call", dict(name="consult_peer", arguments=args), 2)
    body = result["content"][0]["text"]
    if result.get("isError"):
        return {"error": body}
    return json.loads(body)


def snapshot(api, state, status, reserve, spent, effect, ledger, daily=True):
    run = api.call(RUN)
    equal(run["status"], status, "v1 status")
    if daily:
        budget = api.call("/usage")["usage_report"]
        equal((budget["reserved_micro_usd"], budget["settled_micro_usd"]),
              (reserve, spent), "v1 daily usage")
    # Read the persisted history independently of the API's daily aggregate.
    with closing(sqlite3.connect((state / "control.sqlite").as_uri() + "?mode=ro",
                                 uri=True)) as db:
        effects = db.execute("SELECT status, external_receipt_id FROM external_effects").fetchall()
        rows = db.execute("SELECT state,reserved_micro_usd,settled_micro_usd,"
                          "input_units,output_units FROM usage_ledger").fetchall()
    equal([row[0] for row in effects], [effect], "v1 effect")
    tokens = (INPUT, GENERATED) if ledger == "settled" else (0, 0)
    equal(rows, [(ledger, RESERVE, spent, *tokens)] if ledger else [], "v1 ledger")
    result = {
        "status": run["status"], "reason": run["stop_reason"], "effect": effects[0][0],
        "ledger": rows[0][0] if rows else None,
        "reserved_micro_usd": rows[0][1] if rows and rows[0][0] == "reserved" else 0,
        "spent_micro_usd": rows[0][2] if rows else 0,
    }
    if effect == "confirmed":
        result["provider_receipt"] = effects[0][1]
    return result


def replay(api, after=0):
    with api.open(SESSION + f"/stream?after_event_id={after}") as res:
        return list(events(res))


def finish_host_run(api, text):
    """The host explicitly publishes the assistant message and advances the run."""
    equal(api.call(RUN)["status"], "running", "host step still required")
    message = dict(run_id="one", kind="assistant_msg", text=text, trust="untrusted", turn_seq=1)
    event = api.call(SESSION + "/events", message, 201)
    api.call(RUN + "/step", {"obs": {"ModelCompleted": True, "BudgetOK": True}})
    frames = replay(api)
    equal([e["event"] for e in frames], ["session_event", "replay_sync"],
          "v1 persisted SSE")
    equal(frames[0]["data"]["text_content"], OUTPUT, "v1 replay output")
    equal(frames[-1]["data"]["watermark_event_id"], event["event_id"], "watermark")
    equal(replay(api, event["event_id"]), frames[1:], "v1 resume")
    return frames


def scenario(binary, state, mode):
    cap = LOW_LIMIT if mode == "denied" else LIMIT
    epoch = int(time.time())
    report = {}
    with provider(False, mode) as fixture, ThreadPoolExecutor(1) as pool:
        billed = RESERVE if fixture.cost is None else min(fixture.cost, RESERVE)
        with launch(binary, state, fixture, cap, epoch) as (proc, api):
            equal(api.call(SESSION + "/runs", CREATE, 202)["status"], "running", "create")
            equal(len(fixture.calls), 0, "v1 create alone")
            if mode == "denied":
                denied = consult(api)
                require("budget ceiling exceeded" in denied.get("error", ""), str(denied))
                api.call(RUN + "/step", {"obs": {"BudgetOK": False}})
                report["final"] = snapshot(api, state, "failed", 0, 0, "failed", None)
                equal(len(fixture.calls), 0, "denied v1 request count")
                return {**report, "provider_calls": len(fixture.calls)}
            task = pool.submit(consult, api)
            try:
                if not fixture.first.wait(WAIT):
                    detail = task.result() if task.done() else "timeout"
                    raise AssertionError(f"v1 did not dispatch: {detail}")
                if fixture.errors:
                    raise fixture.errors[0]
                require(not task.done(), "v1 consultation returned before JSON finished")
                report["in_flight"] = snapshot(api, state, "running", RESERVE, 0,
                                               "dispatched_unknown", "reserved")
                frames = replay(api)
                equal(frames, [{"event": "replay_sync", "data": {"watermark_event_id": 0}}],
                      "in-flight v1 SSE")
                report["in_flight_events"] = [e["event"] for e in frames]
                if mode == "crash":
                    crash(proc, fixture)
                    try:
                        task.result(timeout=WAIT)
                    except (ConnectionError, http.client.IncompleteRead):
                        pass
                    else:
                        raise AssertionError("v1 MCP returned a complete reply after SIGKILL")
                elif mode == "cancel":
                    require(not fixture.disconnected.is_set(), "v1 provider already closed")
                    for reason in ("cancel-now", "ignored"):
                        reply = api.call(RUN + "/cancel", {"reason": reason})
                        equal(reply["status"], "cancelled", "v1 cancel status")
                        equal(reply["stop_reason"], "cancel-now", "v1 cancel reason")
                    report["at_cancel"] = snapshot(api, state, "cancelled", RESERVE, 0,
                                                   "dispatched_unknown", "reserved")
            finally:
                fixture.release.set()
            if mode != "crash":
                result = task.result(timeout=WAIT)
                expected = dict(content=OUTPUT, input_tokens=INPUT, output_tokens=GENERATED,
                                cost_micro_usd=fixture.cost or 0)
                report["provider_result"] = {k: result[k] for k in expected}
                equal(report["provider_result"], expected, "v1 MCP result")
                require(not fixture.disconnected.is_set(), "v1 upstream closed before release")
                if mode in COST_CASES:
                    frames = finish_host_run(api, result["content"])
                    report["host_appended_events"] = [e["event"] for e in frames]
                else:
                    late = {"obs": {"ModelCompleted": True, "BudgetOK": True}}
                    api.call(RUN + "/step", late, 409)
                    report["upstream_closed_before_usage"] = fixture.disconnected.is_set()
                status = "completed" if mode in COST_CASES else "cancelled"
                report["final"] = snapshot(api, state, status, 0, billed, "confirmed", "settled")
                expected = MODEL
                if fixture.cost is not None and fixture.cost > RESERVE:
                    expected += f"|overage_micro_usd={fixture.cost - RESERVE}"
                equal(report["final"]["provider_receipt"], expected, "v1 overage annotation")
        with launch(binary, state, fixture, cap, epoch) as (_, api):
            if mode == "crash":
                report["restart"] = snapshot(api, state, "running", RESERVE, 0,
                                             "dispatched_unknown", "reserved")
            else:
                report["restart"] = snapshot(api, state, status, 0, billed, "confirmed", "settled")
            equal(replay(api), frames, "v1 post-restart SSE")
            duplicate = api.call(SESSION + "/runs", CREATE, 202)
            equal((duplicate["run_id"], duplicate["deduplicated"]), ("one", True),
                  "v1 durable idempotency")
            api.call(SESSION + "/runs", {**CREATE, "prompt": "mismatch"}, 409)
        if mode == "crash":
            # The v1 effect lease is 120s. The API heartbeat timeout is 300s.
            # Cross-midnight daily totals may be zero, so inspect history here.
            with launch(binary, state, fixture, cap, epoch + 600) as (_, api):
                report["restart_clock_plus_600s"] = snapshot(
                    api, state, "reconcile_required", 0, RESERVE, "reconcile_required",
                    "settled_uncancelable_unknown", daily=False)
        equal(len(fixture.calls), 1, "v1 provider calls including restart")
        return {**report, "provider_calls": len(fixture.calls)}
