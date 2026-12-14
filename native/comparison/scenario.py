"""Shared loopback fixture, process lifecycle and authenticated HTTP client."""
from contextlib import contextmanager
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import select
import signal
import socket
import subprocess
import threading
import time

MODEL, PROMPT, OUTPUT = "fixture-v1", "Return OK", "OK"
MAX_TOKENS, RESERVE, LIMIT, LOW_LIMIT = 16, 100, 150, 99
INPUT, GENERATED, COST = 7, 2, 42
COST_CASES = {"success": COST, "zero_cost": 0, "missing_cost": None, "overrun": 201}
CASES = (*COST_CASES, "denied", "cancel", "crash")
WAIT = 10


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def equal(actual, expected, label):
    require(actual == expected, f"{label}: expected {expected!r}, got {actual!r}")


def compact(obj):
    return json.dumps(obj, separators=(",", ":")).encode()


class Provider(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_POST(self):
        fixture = self.server
        try:
            equal(self.path, "/v1/chat/completions", "provider path")
            require("Authorization" not in self.headers, "unexpected inference credential")
            raw = self.rfile.read(int(self.headers["Content-Length"]))
            body = json.loads(raw)
            fixture.calls.append(body)
            equal(body["model"], MODEL, "model")
            equal(body["messages"], [{"role": "user", "content": PROMPT}], "messages")
            equal(body["max_tokens"], MAX_TOKENS, "max_tokens")
            equal(body.get("stream", False), fixture.stream, "provider stream flag")
            usage = dict(prompt_tokens=INPUT, completion_tokens=GENERATED,
                         total_tokens=INPUT + GENERATED)
            if fixture.cost is not None:
                usage["cost"] = fixture.cost / 1_000_000
            if fixture.stream:
                equal(body["stream_options"]["include_usage"], True, "request usage")
                def frame(token, stop):
                    choice = dict(index=0, delta={"content": token}, finish_reason=stop)
                    return b"data: " + compact(dict(model=MODEL, choices=[choice])) + b"\n\n"
                first = frame("O", None)
                rest = (frame("K", "stop") + b"data: " +
                        compact(dict(model=MODEL, choices=[], usage=usage)) +
                        b"\n\ndata: [DONE]\n\n")
                mime = "text/event-stream"
            else:
                choice = dict(index=0, message=dict(role="assistant", content=OUTPUT),
                              finish_reason="stop")
                result = compact(dict(model=MODEL, choices=[choice], usage=usage))
                cut = result.index(b'"OK"') + 2
                first, rest = result[:cut], result[cut:]
                mime = "application/json"
            self.send_response(200)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(first) + len(rest)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(first)
            self.wfile.flush()
            fixture.first.set()
            # Hold the final token AND usage until the client has made its
            # observations. A TCP EOF before release proves upstream disconnect.
            deadline = time.monotonic() + 2 * WAIT
            while not fixture.release.is_set():
                require(time.monotonic() < deadline, "fixture release timed out")
                if select.select([self.connection], [], [], 0.01)[0]:
                    try:
                        equal(self.connection.recv(1, socket.MSG_PEEK), b"", "client EOF")
                    except ConnectionResetError:
                        pass
                    fixture.disconnected.set()
                    return
            self.wfile.write(rest)
            self.wfile.flush()
        except Exception as exc:
            fixture.errors.append(exc)
            fixture.first.set()
        finally:
            fixture.finished.set()


@contextmanager
def provider(stream, mode):
    with ThreadingHTTPServer(("127.0.0.1", 0), Provider) as fixture:
        fixture.stream = stream
        fixture.cost = COST_CASES.get(mode, COST)
        fixture.calls, fixture.errors = [], []
        fixture.first, fixture.release = threading.Event(), threading.Event()
        fixture.disconnected, fixture.finished = threading.Event(), threading.Event()
        thread = threading.Thread(target=fixture.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        try:
            yield fixture
        finally:
            fixture.release.set()
            fixture.shutdown()
            thread.join()
            if fixture.calls:
                require(fixture.finished.wait(WAIT), "provider did not finish")
            if fixture.errors:
                raise fixture.errors[0]


@contextmanager
def child(command, state):
    # Neither service inherits real model credentials, proxies or a user HOME.
    env = {k: os.environ[k] for k in ("PATH", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH")
           if k in os.environ}
    env["HOME"] = str(state)
    with subprocess.Popen(command, cwd=state, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          env=env) as proc:
        try:
            require(select.select([proc.stdout], [], [], WAIT)[0], "startup timed out")
            line = proc.stdout.readline().decode().strip()
            require(line, f"server failed to start (exit={proc.poll()})")
            yield proc, line
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


def crash(proc, fixture):
    """Prove the target was killed while a model response was outstanding."""
    require(not fixture.release.is_set() and not fixture.disconnected.is_set(),
            "provider exchange ended before SIGKILL")
    equal(proc.poll(), None, "service exited before SIGKILL")
    proc.kill()
    equal(proc.wait(timeout=WAIT), -signal.SIGKILL, "abnormal termination")
    require(fixture.disconnected.wait(WAIT), "SIGKILL did not close provider connection")


class API:
    def __init__(self, port, token, prefix):
        self.port, self.token, self.prefix = port, token, prefix

    @contextmanager
    def open(self, path, data=None, status=200, **headers):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=WAIT)
        headers["Authorization"] = "Bearer " + self.token
        if data is not None:
            headers["Content-Type"] = "application/json"
        try:
            conn.request("GET" if data is None else "POST", self.prefix + path,
                         None if data is None else compact(data), headers)
            res = conn.getresponse()
            if res.status != status:
                raise AssertionError(f"{path}: expected HTTP {status}, got {res.status}: "
                                     f"{res.read(1024)!r}")
            with res:
                yield res
        finally:
            conn.close()

    def call(self, path, data=None, status=200):
        with self.open(path, data, status) as res:
            return json.load(res)


def events(res):
    """Read real SSE frames one at a time, including over chunked HTTP."""
    equal(res.headers.get_content_type(), "text/event-stream", "SSE Content-Type")
    frame, lines = {}, []
    deadline = time.monotonic() + 2 * WAIT
    for raw in res:
        require(time.monotonic() < deadline, "SSE stream did not terminate")
        line = raw.decode().rstrip("\r\n")
        if not line:
            if lines:
                yield {**frame, "data": json.loads("\n".join(lines))}
            frame, lines = {}, []
        elif not line.startswith(":"):
            name, _, value = line.partition(":")
            if name == "data":
                lines.append(value.lstrip(" "))
            elif name in ("event", "id"):
                frame[name] = value.lstrip(" ")
    require(not lines, "truncated SSE frame")
