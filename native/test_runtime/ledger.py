#!/usr/bin/env python3
"""Run bounded, loopback-only HTTP races and audit the resulting v2 ledger.

All state changes go through the real executable. SQLite connections opened by
this driver are read-only. Every scenario uses a fresh directory.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
import http.client
import json
from pathlib import Path
import platform
import shutil
import socket
import sqlite3
import sys
import tempfile
import threading

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "comparison"))
from compare import sha256
from scenario import (API, COST, GENERATED, INPUT, MAX_TOKENS, MODEL, PROMPT, RESERVE,
                      WAIT, child, compact, crash, equal, events, provider, require)
from v2 import PREFIX, budget


@contextmanager
def service(binary, state, port, cap, *, estimate=RESERVE, active=4, timeout_ms=15000):
    command = [binary, "serve", "--state", state, "--port", "0", "--model", MODEL,
               "--provider-port", str(port), "--max-tokens", str(MAX_TOKENS),
               "--budget-micro-usd", str(cap), "--reserve-micro-usd", str(estimate),
               "--max-active", str(active), "--timeout-ms", str(timeout_ms)]
    with child(command, state) as (proc, banner):
        host, bound = banner.rsplit(":", 1)
        equal(host, "LISTEN 127.0.0.1", "service host")
        token = (state / "api.token").read_text().strip()
        yield proc, API(int(bound), token, PREFIX)


def request(key):
    return {"idempotency_key": key, "prompt": PROMPT}


def submit(api, key):
    return api.call("/runs", request(key), 202)["run_id"]


def wait_run(api, run_id, status, text):
    """Use the event stream as a barrier, then verify the committed snapshot."""
    path = "/runs/" + run_id
    marker = "delta" if status == "running" else "terminal"
    with api.open(path + "/events", Accept="text/event-stream") as res:
        frame = next((e for e in events(res) if e["event"] == marker), None)
        require(frame is not None, f"no {marker} event")
    run = api.call(path)
    equal((run["status"], run["text"]), (status, text), "committed state")
    return run


def race(api, path, bodies):
    """Connect each client before any client posts. Keep every HTTP result."""
    start = threading.Barrier(len(bodies), timeout=WAIT)

    def send(body):
        headers = {"Authorization": "Bearer " + api.token, "Content-Type": "application/json"}
        with closing(http.client.HTTPConnection("127.0.0.1", api.port, timeout=WAIT)) as conn:
            conn.connect()
            start.wait()
            conn.request("POST", api.prefix + path, compact(body), headers)
            with conn.getresponse() as response:
                return response.status, json.load(response)

    with ThreadPoolExecutor(max_workers=len(bodies)) as pool:
        return list(pool.map(send, bodies))


def audit(api, state, cap, count, held, spent):
    """Compare quiescent HTTP snapshots with the actual calls and event history."""
    info = budget(api, held, spent, cap)
    uri = (state / "native-v2.sqlite3").as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        equal(db.execute("PRAGMA integrity_check").fetchall(), [("ok",)], "integrity")
        equal(db.execute("PRAGMA foreign_key_check").fetchall(), [], "foreign keys")
        equal(db.execute("SELECT count(*) FROM runs").fetchone(), (count,), "run count")
        equal(db.execute("SELECT count(*),sum(held),sum(spent) FROM calls").fetchone(),
              (count, held, spent), "SQL ledger totals")
        rows = db.execute("""
            SELECT id,status,reason,budget_limit,phase,estimate,held,spent,method,reference
            FROM runs JOIN calls ON id=run WHERE step=1 ORDER BY serial DESC
        """).fetchall()
        equal(len(rows), count, "one model call per run")
        pending = []
        for run_id, status, reason, limit, phase, estimate, hold, charge, method, ref in rows:
            run = api.call("/runs/" + run_id)
            equal((run["status"], run["reason"], run["budget_limit_micro_usd"]),
                  (status, reason, limit), "run history")
            call, = run["calls"]
            equal((call["phase"], call["estimate_micro_usd"], call["reserved_micro_usd"],
                   call["spent_micro_usd"], call["method"], call["reference"]),
                  (phase, estimate, hold, charge, method, ref), "per-call history")
            equal((run["reserved_micro_usd"], run["spent_micro_usd"]),
                  (hold, charge), "per-run totals")
            equal(run["billing_state"], "reserved" if phase == "dispatched" else phase,
                  "run billing state")
            equal(estimate, RESERVE, "original reservation estimate")
            equal(hold, estimate if phase in ("dispatched", "reconcile_required") else 0,
                  "reservation conservation")
            if status == "completed":
                equal((phase, method, charge, run["input_tokens"], run["output_tokens"]),
                      ("settled", "provider", COST, INPUT, GENERATED), "provider bill")
            elif phase == "settled":
                require(method == "operator" and ref, "missing operator confirmation")
            else:
                equal(charge, 0, "unsettled call charged")
                methods = {"dispatched": "", "refunded": "pre_send",
                           "reconcile_required": "unknown"}
                equal(method, methods[phase], "non-settled method")
            if phase == "reconcile_required":
                pending.append(run_id)
            history = db.execute("SELECT seq,kind,payload,delta FROM events "
                                "WHERE run=? ORDER BY seq", (run_id,)).fetchall()
            equal([r[0] for r in history], list(range(1, len(history) + 1)), "event sequence")
            kinds = ["queued", "running"] + ["delta"] * len(run["text"])
            if status != "running":
                kinds.append("terminal")
                terminal = json.loads(history[-1][2])
                equal((terminal["status"], terminal["reason"]), (status, reason), "terminal")
            equal([r[1] for r in history], kinds, "no extra events")
            equal(b"".join(r[3] for r in history).decode(), run["text"], "persisted deltas")
        equal([r["run_id"] for r in api.call("/runs?pending=1")["runs"]],
              pending, "pending reconciliation list")
    return {**info, "runs": count, "pending": len(pending)}


def compete(binary, state, *, active_limit=False):
    # Separate the two admission gates. Keep the successful requests in flight
    # until every rejected client has received its answer.
    cap, active = (500, 1) if active_limit else (200, 4)
    accepted, code, reason = ((1, 429, "too_many_runs") if active_limit else
                              (2, 409, "budget_exhausted"))
    with provider(True, "success") as model:
        with service(binary, state, model.server_port, cap, active=active) as (_, api):
            results = race(api, "/runs", [request(f"job{i}") for i in range(6)])
            allowed = [r["run_id"] for c, r in results if c == 202]
            equal(len(set(allowed)), accepted, "unique admissions")
            equal([(c, r.get("error")) for c, r in results if c != 202],
                  [(code, reason)] * (6 - accepted), "rejected competitors")
            for run_id in allowed:
                wait_run(api, run_id, "running", "O")
            before = audit(api, state, cap, accepted, accepted * RESERVE, 0)
            equal(len(model.calls), accepted, "dispatch count while held")
            model.release.set()
            for run_id in allowed:
                wait_run(api, run_id, "completed", "OK")
            # New work must be admitted once the held estimates are released.
            wait_run(api, submit(api, "after"), "completed", "OK")
            after = audit(api, state, cap, accepted + 1, 0, COST * (accepted + 1))
        equal(len(model.calls), accepted + 1, "admitted provider calls")
        return {"competitors": 6, "admitted": accepted, "rejected_with": reason,
                "in_flight": before, "final": after, "provider_calls": len(model.calls)}


def reconcile_race(api, state, path):
    operator = API(api.port, (state / "operator.token").read_text().strip(), PREFIX)
    a = {"cost_micro_usd": 17, "reference": "a"}
    b = {"cost_micro_usd": 59, "reference": "b"}
    receipts = [a, b] * 3
    replies = race(operator, path + "/reconcile", receipts)
    result = api.call(path)
    entry, = result["calls"]
    winner = {"cost_micro_usd": entry["spent_micro_usd"], "reference": entry["reference"]}
    require(winner in (a, b), "stored receipt is not one of the submitted pairs")
    equal(entry["method"], "operator", "settlement authority")
    confirmation = {**winner, "run_id": result["run_id"], "step": 1,
                    "status": "cancelled", "billing_state": "settled"}
    for receipt, (code, body) in zip(receipts, replies):
        if receipt == winner:
            equal((code, body), (200, confirmation), "minimal receipt confirmation")
        else:
            equal((code, body["error"]), (409, "not_pending"), "conflicting receipt")
    return result


def duplicate_cancel(binary, state):
    with provider(True, "success") as model:
        with service(binary, state, model.server_port, 100) as (_, api):
            same = request("same")
            results = race(api, "/runs", [same] * 8)
            equal(sorted(c for c, _ in results), [200] * 7 + [202], "same key")
            run_id, = {body["run_id"] for _, body in results}
            path = "/runs/" + run_id
            wait_run(api, run_id, "running", "O")
            for change in ({"prompt": "changed"}, {"context": {"key": "changed"}}):
                conflict = api.call("/runs", {**same, **change}, 409)
                equal(conflict["error"], "idempotency_conflict", "same key, different request")
            audit(api, state, 100, 1, 100, 0)
            require(not model.disconnected.is_set(), "provider closed before cancellation")
            cancels = race(api, path + "/cancel", [{}] * 6)
            require(model.disconnected.wait(WAIT), "cancellation left provider connected")
            result = wait_run(api, run_id, "cancelled", "O")
            for code, body in cancels:
                equal(code, 200, "cancel status")
                for field in ("run_id", "status", "reason", "text", "billing_state",
                              "reserved_micro_usd", "spent_micro_usd"):
                    equal(body[field], result[field], "concurrent cancel " + field)
            equal(result["reason"], "client_cancelled", "cancel reason")
            before = audit(api, state, 100, 1, 100, 0)
            denied = api.call("/runs", request("blocked"), 409)
            equal(denied["error"], "budget_exhausted", "pending hold blocks a new call")
        # A restart guarantees the cancelled worker is no longer draining.
        with service(binary, state, model.server_port, 100) as (_, api):
            equal(audit(api, state, 100, 1, 100, 0), before, "preserved pending charge")
            settled = reconcile_race(api, state, path)
            spent = settled["spent_micro_usd"]
            equal(settled["status"], "cancelled", "reconciliation preserves cancellation")
            after = audit(api, state, 100, 1, 0, spent)
        with service(binary, state, model.server_port, 100) as (_, api):
            equal(api.call("/runs", same), settled, "idempotency after restart")
            equal(api.call(path + "/cancel", {}), settled, "cancel after settlement")
            equal(audit(api, state, 100, 1, 0, spent), after, "durable operator receipt")
        equal(len(model.calls), 1, "no duplicate sends")
        return {"concurrent_submissions": 8, "concurrent_cancels": 6, "operator_posts": 6,
                "receipt_confirmations": 3, "receipt_conflicts": 3, "after_cancel": before,
                "restarted": after, "provider_calls": len(model.calls)}


def timeout(binary, state):
    with provider(True, "success") as model:
        with service(binary, state, model.server_port, 100, timeout_ms=1250) as (_, api):
            run_id = submit(api, "timeout")
            require(model.first.wait(WAIT), "timeout before provider dispatch")
            run = wait_run(api, run_id, "failed", "O")
            equal(run["reason"], "timeout", "post-dispatch failure")
            require(model.disconnected.wait(WAIT), "timeout left socket open")
            held = audit(api, state, 100, 1, 100, 0)
        with service(binary, state, model.server_port, 100) as (_, api):
            equal(api.call("/runs", request("timeout")), run, "timeout persisted")
            equal(audit(api, state, 100, 1, 100, 0), held, "timeout holds funds")
        equal(len(model.calls), 1, "no timeout retry")
        return {"reason": run["reason"], "restarted": held, "provider_calls": len(model.calls)}


def refused(binary, state):
    # Reserve a loopback port without listening. No other process can take it.
    with socket.socket() as unused:
        unused.bind(("127.0.0.1", 0))
        with service(binary, state, unused.getsockname()[1], 100) as (_, api):
            result = wait_run(api, submit(api, "first"), "failed", "")
            call, = result["calls"]
            equal((result["reason"], call["phase"], call["method"]),
                  ("connect_failed", "refunded", "pre_send"), "pre-send refund")
            refunded = audit(api, state, 100, 1, 0, 0)
    # Reuse the full budget after restart, without retrying the failed key.
    with provider(True, "success") as model:
        model.release.set()
        with service(binary, state, model.server_port, 100) as (_, api):
            equal(api.call("/runs", request("first")), result, "durable refund")
            wait_run(api, submit(api, "second"), "completed", "OK")
            after = audit(api, state, 100, 2, 0, COST)
        equal(len(model.calls), 1, "one new dispatch after refund")
        return {"reason": result["reason"], "refunded": refunded,
                "final": after, "provider_calls": len(model.calls)}


def recovery(binary, state):
    # Preserve one completed run, then kill a service with two dispatched calls.
    with provider(True, "success") as initial:
        initial.release.set()
        with service(binary, state, initial.server_port, 250) as (_, api):
            stable = wait_run(api, submit(api, "stable"), "completed", "OK")
        equal(len(initial.calls), 1, "first bill")
    with provider(True, "success") as model:
        with service(binary, state, model.server_port, 250) as (proc, api):
            ids = [submit(api, f"open{i}") for i in range(2)]
            for run_id in ids:
                wait_run(api, run_id, "running", "O")
            before = audit(api, state, 250, 3, 200, COST)
            crash(proc, model)
        # Change only the cap. Prior bills and pending estimates keep their values.
        with service(binary, state, model.server_port, 120) as (_, api):
            equal(api.call("/runs", request("stable")), stable, "stable run survived SIGKILL")
            pending = audit(api, state, 120, 3, 200, COST)
            items = api.call("/runs?pending=1")["runs"]
            equal([row["run_id"] for row in items], ids[::-1], "pending newest first")
            cursor = items[0]["serial"]
            older = api.call(f"/runs?pending=1&before={cursor}")["runs"]
            equal(older, items[1:], "pending cursor")
            for i, run_id in enumerate(ids):
                run = api.call("/runs", request(f"open{i}"))
                equal((run["run_id"], run["status"], run["reason"], run["text"]),
                      (run_id, "interrupted", "service_restarted", "O"), "recovery")
            equal(api.call("/runs", request("new"), 409)["error"],
                  "budget_exhausted", "reduced limit")
            equal(len(model.calls), 2, "no recovery retry")
        # Independently change the current estimate. Both historical holds stay 100.
        with service(binary, state, model.server_port, 120, estimate=13) as (_, api):
            equal(audit(api, state, 120, 3, 200, COST), pending, "immutable estimates")
            operator = API(api.port, (state / "operator.token").read_text().strip(), PREFIX)
            for i, actual in enumerate((20, 0)):
                route = f"/runs/{ids[i]}/reconcile"
                receipt = {"cost_micro_usd": actual, "reference": f"invoice{i}"}
                if i == 1:
                    conflict = operator.call(route, {**receipt, "reference": "invoice0"}, 409)
                    equal(conflict["error"], "reference_in_use", "receipt reused on another run")
                    audit(api, state, 120, 3, 100, COST + 20)
                confirmation = {**receipt, "run_id": ids[i], "step": 1,
                                "status": "interrupted", "billing_state": "settled"}
                equal(operator.call(route, receipt), confirmation, "operator receipt")
                audit(api, state, 120, 3, 100 * (1 - i), COST + 20)
        # A new limit exactly equal to spent + estimate allows one more call.
        model.release.set()
        with service(binary, state, model.server_port, 162) as (_, api):
            audit(api, state, 162, 3, 0, COST + 20)
            wait_run(api, submit(api, "new"), "completed", "OK")
            final = audit(api, state, 162, 4, 0, 2 * COST + 20)
        equal(len(model.calls), 3, "only the new request dispatched after recovery")
        return {"before_kill": before, "lower_limit": pending, "raised_limit": final,
                "provider_calls": len(initial.calls) + len(model.calls)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lean-bin", type=Path, required=True)
    args = parser.parse_args()
    tests = {
        "competing_reservations": compete,
        "active_limit": lambda b, s: compete(b, s, active_limit=True),
        "same_key_cancel_receipts": duplicate_cancel,
        "post_dispatch_timeout": timeout,
        "pre_send_refund": refused,
        "mixed_restart_and_limit_changes": recovery,
    }
    with tempfile.TemporaryDirectory(prefix="leanrein-ledger-") as temp:
        root = Path(temp).resolve()
        binary = root / "leanrein"
        shutil.copyfile(args.lean_bin, binary)
        binary.chmod(0o700)
        report = {"schema": "leanrein.ledger.v1", "system": platform.system(),
                  "machine": platform.machine(), "lean_sha256": sha256(binary), "cases": {}}
        for name, test in tests.items():
            state = root / name
            state.mkdir(mode=0o700)
            report["cases"][name] = test(binary, state)
        report["result"] = "PASS"
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
