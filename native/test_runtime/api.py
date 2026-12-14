#!/usr/bin/env python3
"""Black-box contract, state ownership, tool loop and recovery tests. No network beyond loopback."""
import argparse
from contextlib import closing, contextmanager
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import platform
import select
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading

NATIVE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(NATIVE / "comparison"))
from scenario import API, WAIT, equal, events, require
import totals

ROOT = "/api/v2"
TOKEN = "synthetic-run-credential-123"
SPEC = json.loads((NATIVE / "openapi.v2.json").read_bytes())
SCHEMAS = SPEC["components"]["schemas"]


def shape(name, value):
    """Check exact public field sets against the released OpenAPI schemas."""
    schema = SCHEMAS[name]
    equal(sorted(value), sorted(schema["required"]), name + " fields")
    for key, prop in schema["properties"].items():
        if "enum" in prop:
            require(value[key] in prop["enum"], name + "." + key)
        if prop.get("type") == "integer":
            require(type(value[key]) is int and prop["minimum"] <= value[key] <= prop["maximum"],
                    name + "." + key)
        if prop.get("type") == "array" and "$ref" in prop["items"]:
            for item in value[key]:
                shape(prop["items"]["$ref"].split("/")[-1], item)
    return value


class Model(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.seen.append((self.path, self.headers.get("Authorization"), request))
        if not self.server.replies:
            self.send_error(500)
            return
        reply = self.server.replies.pop(0)
        stream = isinstance(reply, list)
        if stream:
            value = b"".join(b"data: " + json.dumps(event).encode() + b"\n\n"
                             for event in reply) + b"data: [DONE]\n\n"
        else:
            value = json.dumps(reply, ensure_ascii=False).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream" if stream else "application/json")
        self.send_header("Content-Length", str(len(value)))
        self.end_headers()
        self.wfile.write(value)


def answer(content, cost=20, *, key=None, name="lookup_context", extra=False, finish="stop"):
    msg = {"role": "assistant", "content": content}
    if key is not None:
        args = {"key": key}
        if extra:
            args["other"] = 1
        msg["tool_calls"] = [{"type": "function", "id": "call-1", "function": {
            "name": name, "arguments": json.dumps(args)}}]
        finish = "tool_calls"
    usage = {"prompt_tokens": 7, "completion_tokens": 2, "total_tokens": 9}
    if cost is not None:
        usage["cost_micro_usd"] = cost
    return {"choices": [{"index": 0, "message": msg, "finish_reason": finish}], "usage": usage}


def command(binary, state, model, *extra):
    return [binary, "serve", "--state", state, "--port", "0", "--provider-port",
            str(model.server_port), "--model", "local/demo", "--budget-micro-usd", "150",
            "--reserve-micro-usd", "100", "--max-tokens", "16", *extra]


def environment(state):
    return {"HOME": str(state.parent), "PATH": os.environ["PATH"], "LEANREIN_PROVIDER_TOKEN": TOKEN}


def reject(binary, state, model, *extra):
    result = subprocess.run(command(binary, state, model, *extra), env=environment(state),
                            cwd=state.parent, capture_output=True, timeout=5)
    require(result.returncode in (1, 2) and b"LISTEN" not in result.stdout, "expected startup rejection")
    require(TOKEN.encode() not in result.stderr, "credential in error")


@contextmanager
def service(binary, state, model, *extra):
    with subprocess.Popen(command(binary, state, model, *extra), env=environment(state),
                          cwd=state.parent, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        try:
            require(select.select([proc.stdout], [], [], WAIT)[0], "startup timeout")
            address = proc.stdout.readline().decode().strip().rsplit(":", 1)
            equal(address[0], "LISTEN 127.0.0.1", "local endpoint")
            api = API(int(address[1]), (state / "api.token").read_text().strip(), ROOT)
            admin = API(api.port, (state / "operator.token").read_text().strip(), ROOT)
            require(len(api.token) == 64 and len(admin.token) == 64 and api.token != admin.token,
                    "distinct credentials")
            yield api, admin
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            require(not proc.stderr.read(), "unexpected server error output")


def raw(api, path, expected, *, data=None, headers=()):
    with closing(http.client.HTTPConnection("127.0.0.1", api.port, timeout=WAIT)) as conn:
        conn.putrequest("GET" if data is None else "POST", path)
        for k, v in headers:
            conn.putheader(k, v)
        if data is not None:
            conn.putheader("Content-Length", str(len(data)))
        conn.endheaders(data)
        res = conn.getresponse()
        equal(res.status, expected, path)
        return json.load(res)


def protocol(binary, root, model):
    state = root / "protocol"
    with service(binary, state, model) as (api, admin):
        equal(shape("Health", raw(api, "/healthz", 200))["version"], SPEC["info"]["version"], "version")
        equal(shape("Service", api.call(""))["max_steps"], 4, "step limit")
        equal(shape("Budget", api.call("/budget"))["available_micro_usd"], 150, "empty budget")
        equal(shape("Page", api.call("/runs"))["runs"], [], "empty runs")
        equal(shape("Page", api.call("/runs?pending=1&before=10"))["runs"], [], "pending page")
        for path in ("/runs?since=1", "/runs?before=0&before=1", "/runs?pending=2"):
            shape("Error", api.call(path, status=400))
        auth = ("Authorization", "Bearer " + api.token)
        for headers in ([], [("Authorization", "Bearer unknown")], [auth, auth]):
            raw(api, ROOT + "/budget", 401, headers=headers)
        admin.call("/budget", status=403)
        admin.call("/runs", {}, 403)
        api.call("/runs/nil/reconcile", {}, 403)
        admin.call("/runs/nil/reconcile", {"cost_micro_usd": 0, "reference": "none"}, 404)
        api.call("/runs/nil", status=404)
        api.call("/runs/nil/cancel", {}, 404)
        api.call("/runs/nil/events", status=404)
        body = {"prompt": "sample", "idempotency_key": "test"}
        for change in ({"model": "other"}, {"url": "redirect"}, {"prompt": " \t "},
                       {"prompt": "あ" * 11000}, {"idempotency_key": "bad key"},
                       {"context": None}, {"context": {"x": 1}}, {"context": {"x": "a"*8193}},
                       {"context": {str(i): "x" for i in range(33)}}):
            api.call("/runs", {**body, **change}, 400)
        raw(api, ROOT + "/runs", 415, data=b"{}", headers=[auth])
        for data in (b'{"idempotency_key":"a","prompt":"b","prompt":"c"}', b"\xff", b"[" * 90,
                     b'{"prompt":"ok","idempotency_key":"1","context":1e999999}'):
            raw(api, ROOT + "/runs", 400, data=data, headers=[auth, ("Content-Type", "application/json")])
        model.replies = [answer("ok", None)]
        path, run, _ = run_to_end(api, body)
        equal(run["billing_state"], "reconcile_required", "unknown cost")
        equal(shape("Page", api.call("/runs?pending=1"))["runs"][0]["run_id"], run["run_id"], "pending")
        equal(api.call("/runs?before=1")["runs"], [], "exclusive cursor")
        api.call(path + "/cancel", {"reason": "override"}, 400)
        raw(api, ROOT + path + "/events", 400, headers=[auth, ("Last-Event-ID", "-1")])
        raw(api, ROOT + path + "/events", 409, headers=[auth, ("Last-Event-ID", "999")])
        for amount in (-1, 1.5, 10**12+1):
            admin.call(path + "/reconcile", {"reference": "ops", "cost_micro_usd": amount}, 400)
        receipt = {"reference": "bill-1", "cost_micro_usd": 0}
        shape("Confirmation", admin.call(path + "/reconcile", receipt))
        equal(api.call("/runs?pending=1")["runs"], [], "cleared pending")
        equal(api.call("/budget")["available_micro_usd"], 150, "confirmed zero")
        equal(len(model.seen), 1, "only valid submission can reach provider")
    return {"operations": sum(len(p) for p in SPEC["paths"].values()), "invalid_inputs": "rejected"}


def run_to_end(api, body):
    accepted = shape("Run", api.call("/runs", body, 202))
    path = "/runs/" + accepted["run_id"]
    with api.open(path + "/events") as response:
        frames = list(events(response))
    run = shape("Run", api.call(path))
    equal([int(f["id"]) for f in frames], list(range(1, len(frames)+1)), "consecutive IDs")
    equal("".join(f["data"]["text"] for f in frames if f["event"] == "delta"), run["text"], "text")
    equal([f["event"] for f in frames].count("terminal"), 1, "one terminal event")
    equal(frames[-1]["data"]["status"], run["status"], "terminal status")
    types = {"queued": "Step", "running": "Step", "delta": "Delta", "terminal": "Terminal", "tool": "Tool"}
    for frame in frames:
        shape(types[frame["event"]] + "Event", frame["data"])
    return path, run, frames


def tools(binary, root, model):
    data = {"prompt": "問\u0000合せ", "idempotency_key": "tool", "context": {
        "order": "納品\u0000日", "untouched": "must stay local"}}
    model.replies = [answer("参照中\n", 20, key="order"), answer("OK\u0000です", 42)]
    with service(binary, root / "tools", model) as (api, _):
        path, run, frames = run_to_end(api, data)
        equal([f["event"] for f in frames], ["queued", "running", "delta", "tool",
              "queued", "running", "delta", "terminal"], "tool trace")
        equal((run["status"], run["text"]), ("completed", "参照中\nOK\u0000です"), "UTF-8 and NUL")
        equal((run["input_tokens"], run["output_tokens"], run["spent_micro_usd"],
               run["reserved_micro_usd"]), (14, 4, 62, 0), "per-call settlement")
        equal(api.call("/budget")["available_micro_usd"], 88, "second reservation released")
        replay = {**data, "context": dict(reversed(list(data["context"].items())))}
        equal(api.call("/runs", replay), run, "canonical request")
        equal(api.call(path + "/cancel", {}), run, "terminal immutability")
        api.call("/runs", {**data, "prompt": "問\u0000別"}, 409)
        first, second = model.seen
        for url, bearer, payload in (first, second):
            equal((url, bearer), ("/v1/chat/completions", "Bearer " + TOKEN), "configured peer")
            equal(payload["tools"][0]["function"]["name"], "lookup_context", "capability")
            require("must stay local" not in json.dumps(payload), "unrequested value in model input")
        equal(first[2]["messages"], [{"role": "user", "content": data["prompt"]}], "initial context")
        messages = second[2]["messages"]
        equal([m["role"] for m in messages], ["user", "assistant", "tool"], "follow-up roles")
        equal(json.loads(messages[-1]["content"]), {"value": data["context"]["order"]}, "scoped data")
        equal(messages[-1]["tool_call_id"], "call-1", "tool identity")
    return {"steps": 2, "spent_micro_usd": 62, "utf8_nul": "preserved"}


def boundaries(binary, root, model):
    variants = [
        ("unlisted", [answer("", key="absent")], [], "tool_denied", 20, 0),
        ("arguments", [answer("", key="k", extra=True)], [], "tool_denied", 20, 0),
        ("capability", [answer("", key="k", name="other")], [], "unexpected_tool", 0, 100),
        ("step", [answer("", key="k")], ["--max-steps", "1"], "step_limit", 20, 0),
        ("budget", [answer("", 51, key="k")], [], "budget_exhausted", 51, 0),
        ("unpriced", [answer("", None, key="k")], [], "unpriced_step", 0, 100),
        ("truncated", [answer("part", finish="length")], [], "output_truncated", 20, 0),
        ("echo", [answer(TOKEN[:10], key="k"), answer(TOKEN[10:])], [], "delta_callback_failed", 20, 100),
        ("near", [answer(TOKEN[:10], key="k"), answer("mixed-日" + TOKEN[:3])], [], "", 40, 0),
        ("rates", [answer("a", None)], ["--input-micro-usd-per-ktok", "2",
                                       "--output-micro-usd-per-ktok", "4"], "", 1, 0)]
    for name, replies, options, reason, spent, held in variants:
        model.seen.clear()
        model.replies = list(replies)
        with service(binary, root / name, model, *options) as (api, _):
            body = {"prompt": "sample", "idempotency_key": name, "context": {"k": "sample"}}
            _, run, frames = run_to_end(api, body)
            equal((run["status"], run["reason"]), ("failed" if reason else "completed", reason), name)
            equal((run["spent_micro_usd"], run["reserved_micro_usd"]), (spent, held), name + " bill")
            equal(len(model.seen), len(replies), name + " provider calls")
            if name == "echo":
                equal(run["text"], "", "suppress reflected credential across calls")
                require(not any(f["event"] == "delta" for f in frames), "partial credential in stream")
            if name == "near":
                equal(run["text"], TOKEN[:10] + "mixed-日" + TOKEN[:3], "flush unmatched suffix")
    return [row[0] for row in variants]


def usage_gap(binary, root, model):
    state = root / "usage-gap"
    model.replies = [[
        {"choices": [{"delta": {"content": "ok"}, "finish_reason": "stop"}]},
        {"choices": [], "usage": {"prompt_tokens": 1, "completion_tokens": 1, "cost_micro_usd": 100}},
        {"choices": [], "usage": {"prompt_tokens": 1, "completion_tokens": 2}},
        {"choices": [], "usage": {"prompt_tokens": 1, "completion_tokens": 3, "cost_micro_usd": 1}},
    ]]
    with service(binary, state, model) as (api, _):
        path, run, _ = run_to_end(api, {"prompt": "sample", "idempotency_key": "gap"})
        equal((run["status"], run["reason"], run["billing_state"], run["spent_micro_usd"],
               run["reserved_micro_usd"]), ("failed", "invalid_usage", "reconcile_required", 0, 100),
              "contradictory cumulative cost")
        equal(api.call("/budget")["available_micro_usd"], 50, "no new credit")
    with service(binary, state, model) as (api, _):
        equal(api.call(path), run, "hold survives restart")
        equal(api.call("/runs?pending=1")["runs"][0]["run_id"], run["run_id"], "pending ledger")
    equal(len(model.seen), 1, "no retry")
    return {"reason": run["reason"], "reserved_micro_usd": run["reserved_micro_usd"]}


def rate_floor(binary, root, model):
    # Four tokens at equal rates. Compare the rounded bill with the latest
    # explicit cumulative amount, even after an intervening unpriced report.
    cases = [
        # name, first amount, rate per 1k, final amount, spent, held, method
        ("under", 100, 1, None, 0, 100, "unknown"),
        ("below", 100, 24750, None, 0, 100, "unknown"),
        ("equal", 100, 25000, None, 100, 0, "rates"),
        ("above", 100, 25250, None, 101, 0, "rates"),
        ("rounded", 100, 24751, None, 100, 0, "rates"),
        ("no_previous", None, 1, None, 1, 0, "rates"),
        ("no_rates", 100, None, None, 0, 100, "unknown"),
        ("zero_rate", 100, 0, None, 0, 100, "unknown"),
        ("free", 0, 0, None, 0, 0, "rates"),
        ("explicit", 100, 1, 101, 101, 0, "provider"),
    ]
    results = {}
    for name, first, rate, final, spent, held, method in cases:
        state = root / ("rates-" + name)
        options = [] if rate is None else ["--input-micro-usd-per-ktok", str(rate),
                                           "--output-micro-usd-per-ktok", str(rate)]
        frames = [{"choices": [{"delta": {"content": "ok"}, "finish_reason": "stop"}]}]
        for count, cost in enumerate([first, None, final], 1):
            usage = {"prompt_tokens": 1, "completion_tokens": count}
            if cost is not None:
                usage["cost_micro_usd"] = cost
            frames.append({"choices": [], "usage": usage})
        model.replies, model.seen = [frames], []
        with service(binary, state, model, *options) as (api, _):
            path, run, _ = run_to_end(api, {"prompt": "sample", "idempotency_key": name})
            equal((run["status"], run["billing_state"], run["spent_micro_usd"],
                   run["reserved_micro_usd"], run["calls"][0]["method"]),
                  ("completed", "reconcile_required" if held else "settled", spent, held, method), name)
            equal((run["input_tokens"], run["output_tokens"]), (1, 3), "retain counters")
            budget = api.call("/budget")
            equal(budget["available_micro_usd"], 150 - spent - held, name + " credit")
        with service(binary, state, model, *options) as (api, _):
            equal(api.call(path), run, name + " restart")
            equal(api.call("/budget"), budget, name + " budget after restart")
            pending = api.call("/runs?pending=1")["runs"]
            equal([r["run_id"] for r in pending], [run["run_id"]] if held else [], name + " pending")
        equal(len(model.seen), 1, name + " no retry")
        results[name] = {"spent_micro_usd": spent, "reserved_micro_usd": held, "method": method}
    return results


def budget_totals(binary, root, model):
    state = root / "totals"
    with service(binary, state, model) as (api, _):
        equal(api.call("/budget")["available_micro_usd"], 150, "fresh ledger")
    dbfile = "native-v2.sqlite3"
    with closing(sqlite3.connect(state / dbfile)) as db:
        totals.transitions(db)
        metrics = totals.measure(db)
    model.replies = [answer("paid", 50), answer("unknown", None)]
    with service(binary, state, model) as (api, _):
        run_to_end(api, {"prompt": "settle", "idempotency_key": "settle"})
        _, pending, _ = run_to_end(api, {"prompt": "hold", "idempotency_key": "hold"})
        equal(pending["reserved_micro_usd"], 100, "exact remaining amount")
        before = api.call("/budget")
    with closing(sqlite3.connect(state / dbfile)) as db:
        totals.check(db, (50, 100))
        totals.old_format(db)
    # Force a DDL error midway through a migration. No partial install may survive.
    broken = Path(shutil.copytree(state, root / "migration-failure"))
    with closing(sqlite3.connect(broken / dbfile)) as db:
        db.execute("CREATE INDEX active_runs ON runs(status)")
    reject(binary, broken, model)
    with closing(sqlite3.connect(broken / dbfile)) as db:
        equal(totals.row(db, "PRAGMA user_version"), (1,), "revision rolled back")
        equal(db.execute("SELECT name FROM sqlite_schema WHERE name='budget_totals'").fetchall(),
              [], "no partial migration")
        equal(totals.row(db, totals.HISTORY), (50, 100), "original history preserved")
    for _ in range(2):
        with service(binary, state, model) as (api, _):
            equal(api.call("/budget"), before, "idempotent upgrade")
    with closing(sqlite3.connect(state / dbfile)) as db:
        equal(totals.row(db, "PRAGMA user_version"), (2,), "schema upgraded")
        totals.check(db, (50, 100))
    for name, sql in [("drift", "UPDATE budget_totals SET spent=0"),
                      ("missing", "DROP TRIGGER calls_total_update")]:
        clone = Path(shutil.copytree(state, root / name))
        with closing(sqlite3.connect(clone / dbfile)) as db, db:
            db.execute(sql)
        reject(binary, clone, model)
    model.replies = [answer("over", 201)]
    with service(binary, root / "overrun", model) as (api, _):
        run_to_end(api, {"prompt": "over", "idempotency_key": "over"})
        info = api.call("/budget")
        equal((info["available_micro_usd"], info["over_limit_micro_usd"]), (0, 51), "debt")
    with closing(sqlite3.connect(root / "overrun" / dbfile)) as db:
        totals.check(db, (201, 0))
    return metrics


def storage(binary, root, model):
    state = root / "state"
    model.replies = [answer("final")]
    with service(binary, state, model) as (api, _):
        equal(stat.S_IMODE(state.stat().st_mode), 0o700, "private state directory")
        for name in ("api.token", "operator.token"):
            equal(stat.S_IMODE((state / name).stat().st_mode), 0o600, "private token")
        reject(binary, state, model)
        path, old, _ = run_to_end(api, {"prompt": "test", "idempotency_key": "persist"})
    for index, name in enumerate(("api.token", "operator.token", "native-v2.sqlite3", "service.lock")):
        clone = Path(shutil.copytree(state, root / f"missing-{index}"))
        (clone / name).unlink()
        reject(binary, clone, model)
        require(not (clone / name).exists(), "incomplete state silently re-created")
    truncated = Path(shutil.copytree(state, root / "short"))
    (truncated / "native-v2.sqlite3").write_bytes(b"")
    reject(binary, truncated, model)
    (root / "link").symlink_to(state, target_is_directory=True)
    reject(binary, root / "link", model)
    other = root / "other"
    other.mkdir()
    (other / "state.db").write_bytes(b"separate legacy database")
    reject(binary, other, model)
    equal(list(other.iterdir()), [other / "state.db"], "unrelated state untouched")
    for opts in (["--port", "1"], ["--timeout-ms", "0"], ["--max-steps", "9"],
                 ["--input-micro-usd-per-ktok", "1"], ["--model", "other"]):
        reject(binary, state, model, *opts)
    # Synthetic pre-dispatch crash point. The service is stopped. A queued
    # reservation never reached a provider, so recovery must release it.
    queued = "f" * 32
    with closing(sqlite3.connect(state / "native-v2.sqlite3")) as db, db:
        db.execute("INSERT INTO runs(id,request_key,prompt,context,model,max_tokens,max_steps,budget_limit,status)"
                   " VALUES(?,?,?,?,?,16,4,150,'queued')", (queued, "fixture", b"x", b"{}", "local/demo"))
        db.execute("INSERT INTO calls(run,step,phase,estimate,held,spent) VALUES(?,1,'reserved',100,100,0)",
                   (queued,))
        db.execute("INSERT INTO events(run,seq,kind,payload,delta) VALUES(?,1,'queued',?,?)",
                   (queued, '{"step":1}', b""))
    with service(binary, state, model) as (api, _):
        equal(api.call(path), old, "previous completion")
        q = api.call("/runs/" + queued)
        equal((q["status"], q["billing_state"]), ("interrupted", "refunded"), "queued crash recovery")
        equal(api.call("/budget")["available_micro_usd"], 130, "queued estimate released")
        equal(len(model.seen), 1, "no crash retry")
    return {"missing_files": 4, "exclusive_owner": True, "simulated_queued_recovery": "refunded"}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lean-bin", type=Path, required=True)
    binary = parser.parse_args().lean_bin.resolve(strict=True)
    result = {"schema": "leanrein.api.v2", "platform": platform.system(),
              "sha256": hashlib.sha256(binary.read_bytes()).hexdigest()}
    with tempfile.TemporaryDirectory() as folder, ThreadingHTTPServer(("127.0.0.1", 0), Model) as model:
        thread = threading.Thread(target=model.serve_forever, daemon=True)
        thread.start()
        try:
            for check in (protocol, tools, boundaries, usage_gap, rate_floor, budget_totals, storage):
                model.seen, model.replies = [], []
                result[check.__name__] = check(binary, Path(folder).resolve(), model)
                equal(model.replies, [], "all responses consumed")
        finally:
            model.shutdown()
            thread.join()
    result["status"] = "PASS"
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
