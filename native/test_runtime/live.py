#!/usr/bin/env python3
"""Optional CPU-only real inference. Supply a local instruction GGUF and llama-server.
This is a test driver. The released Lean service never launches another process.
"""
import argparse
from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "comparison"))
from build_control import RELEASE, build_control
from compare import sha256
from scenario import API, LIMIT, MAX_TOKENS, MODEL, PROMPT, RESERVE, child, equal, events, require
import v1
import v2


@contextmanager
def model_server(root, binary, weights):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    args = [binary, "--model", weights, "--host", "127.0.0.1", "--port", str(port),
            "--alias", MODEL, "--device", "none", "--gpu-layers", "0", "--ctx-size", "2048",
            "--threads", "4", "--parallel", "1", "--seed", "19", "--temp", "0",
            "--no-webui", "--no-slots", "--no-warmup"]
    with (root / "server.log").open("wb") as log, subprocess.Popen(
            args, cwd=root, stdout=log, stderr=log, stdin=subprocess.DEVNULL,
            env={"HOME": str(root), "PATH": os.environ["PATH"]}) as proc:
        try:
            deadline = time.monotonic() + 120
            while proc.poll() is None and time.monotonic() < deadline:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
                try:
                    conn.request("GET", "/health")
                    if conn.getresponse().status == 200:
                        break
                except OSError:
                    pass
                finally:
                    conn.close()
                time.sleep(.1)
            else:
                raise RuntimeError("llama-server did not start, check your local binary and GGUF")
            yield SimpleNamespace(server_port=port)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


@contextmanager
def native(binary, state, model, tokens=MAX_TOKENS):
    cmd = [binary, "serve", "--state", state, "--port", "0", "--model", MODEL,
           "--provider-port", str(model.server_port), "--budget-micro-usd", str(LIMIT),
           "--reserve-micro-usd", str(RESERVE), "--max-tokens", str(tokens),
           "--input-micro-usd-per-ktok", "1000", "--output-micro-usd-per-ktok", "2000"]
    with child(cmd, state) as (proc, banner):
        equal(banner.rsplit(":", 1)[0], "LISTEN 127.0.0.1", "loopback")
        token = (state / "api.token").read_text().strip()
        yield proc, API(int(banner.rsplit(":", 1)[1]), token, "/api/v2")


def verify_stream(frames, content, status):
    # One token may contain multiple Unicode characters.
    equal([int(f["id"]) for f in frames], list(range(1, len(frames) + 1)), "event sequence")
    equal([f["event"] for f in frames[:2]], ["queued", "running"], "startup")
    equal(frames[-1]["event"], "terminal", "terminal event")
    equal(frames[-1]["data"]["status"], status, "terminal status")
    require(len(frames) > 3 and all(f["event"] == "delta" for f in frames[2:-1]), "deltas")
    equal("".join(f["data"]["text"] for f in frames[2:-1]), content, "stream reconstruction")


def interrupt(binary, state, model, stop):
    state.mkdir(mode=0o700)
    request = {"idempotency_key": "interrupt",
               "prompt": "List the positive integers from 1 to 999 in order, one per line."}
    with native(binary, state, model, 256) as (proc, api):
        run_id = api.call("/runs", request, 202)["run_id"]
        path = "/runs/" + run_id
        with api.open(path + "/events") as res:
            first = next(e for e in events(res) if e["event"] == "delta")
            if stop == "cancelled":
                equal(api.call(path + "/cancel", {})["status"], stop, "live cancellation")
            else:
                proc.kill()
                equal(proc.wait(timeout=5), -9, "live SIGKILL")
    with native(binary, state, model, 256) as (_, api):
        run = api.call(path)
        equal(run["status"], stop, "interruption outcome")
        equal(api.call("/runs", request), run, "replay after interruption")
        require(run["text"].startswith(first["data"]["text"]), "initial prefix lost")
        equal(run["reserved_micro_usd"], RESERVE, "uncertain cost")
        equal(run["billing_state"], "reconcile_required", "pending receipt")
        with api.open(path + "/events") as res:
            frames = list(events(res))
        verify_stream(frames, run["text"], stop)
        return {"status": stop, "preserved_utf8_bytes": len(run["text"].encode()),
                "events": len(frames), "billing_state": run["billing_state"],
                "held_micro_usd": run["reserved_micro_usd"], "restart": "PASS"}


def measure(root, args):
    control = build_control(root / "build", RELEASE)
    go, lean = root / "go", root / "lean"
    for d in (go, lean):
        d.mkdir(mode=0o700)
    with model_server(root, args.server, args.gguf) as model:
        with v1.launch(control, go, model, LIMIT, int(time.time())) as (_, api):
            api.call(v1.SESSION + "/runs", v1.CREATE, 202)
            result = v1.consult(api)
            require("content" in result and result["content"].strip(), "empty v1 output")
            first = {k: result[k] for k in ("content", "input_tokens", "output_tokens")}
            first["spent_micro_usd"] = api.call("/usage")["usage_report"]["settled_micro_usd"]
            api.call(v1.SESSION + "/events", dict(run_id="one", kind="assistant_msg",
                     text=result["content"], trust="untrusted", turn_seq=1), 201)
            api.call(v1.RUN + "/step", {"obs": {"ModelCompleted": True, "BudgetOK": True}})
            equal(api.call(v1.RUN)["status"], "completed", "Go completion")
        with native(args.lean_bin, lean, model) as (_, api):
            path = "/runs/" + api.call("/runs", v2.CREATE, 202)["run_id"]
            with api.open(path + "/events") as response:
                frames = list(events(response))
            run = api.call(path)
            equal(run["status"], "completed", f"v2 completion ({run['reason']})")
            verify_stream(frames, run["text"], "completed")
            charge = run["input_tokens"] + 2 * run["output_tokens"]
            equal(run["calls"][0]["method"], "rates", "explicit test pricing")
            equal(run["spent_micro_usd"], charge, "token accounting")
            equal(run["reserved_micro_usd"], 0, "released reservation")
            require(run["input_tokens"] > 0 and run["output_tokens"] > 0, "missing token counts")
            second = {k: run[k] for k in ("input_tokens", "output_tokens", "spent_micro_usd")}
            second["content"] = run["text"]
            second["deltas"] = sum(e["event"] == "delta" for e in frames)
        with native(args.lean_bin, lean, model) as (_, api):
            equal(api.call(path), run, "persisted response")
            equal(api.call("/runs", v2.CREATE), run, "idempotent replay")
        # v1 run.ConsultPeer trims model whitespace (internal/run/collab.go).
        # Keep both strings intact in the report and disclose the exact comparison.
        equal(first["content"], second["content"].strip(), "v1 TrimSpace comparison")
        equal(first["input_tokens"], second["input_tokens"], "prompt token count")
        equal(first["output_tokens"], second["output_tokens"], "generation token count")
        interruptions = [interrupt(args.lean_bin, root / mode, model, mode)
                         for mode in ("cancelled", "interrupted")]
        return {"schema": "leanrein.local-model.v1", "interruptions": interruptions, "system": platform.system(),
                "machine": platform.machine(), "server_sha256": sha256(args.server),
                "weights_sha256": sha256(args.gguf), "lean_sha256": sha256(args.lean_bin),
                "prompt": PROMPT, "max_tokens": MAX_TOKENS, "temperature": 0, "seed": 19,
                "exact_bytes_equal": first["content"] == second["content"],
                "v1_trim_equal": True, "go_tag_commit": RELEASE, "go": first, "lean": second, "restart": "PASS",
                "pricing": "Local test rates: 1 and 2 microdollars per token in v2. No paid API."}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for flag in ("--server", "--gguf", "--lean-bin"):
        p.add_argument(flag, required=True, type=lambda s: Path(s).resolve(strict=True))
    options = p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(measure(Path(tmp), options), ensure_ascii=False, indent=2))
