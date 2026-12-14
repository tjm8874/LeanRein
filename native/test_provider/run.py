"""Run from repository root with python3 -B native/test_provider/run.py.

Only this process's ephemeral IPv4 loopback listeners are used. A single
native Lean driver is kept alive so returning a result cannot hide leaked
sockets behind process exit. No model or credential is needed.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import json
import queue
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path

NATIVE = Path(__file__).resolve().parents[1]
TOKEN = "test-only-credential-abcab"
USAGE = {"prompt_tokens": 7, "completion_tokens": 2, "cost": 0.000042}
RECEIPT = {"prompt": 7, "completion": 2, "cost": 42}
HEAD = b"HTTP/1.1 200 OK\r\n"
SSE = HEAD + b"Content-Type: text/event-stream; charset=utf-8\r\n"
CHUNKED = SSE + b"Transfer-Encoding: chunked\r\n\r\n"
DONE = b"data: [DONE]\n\n"


def encode(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()


def frame(obj):
    return b"data: " + encode(obj) + b"\n\n"


def chunk(payload, extension=b""):
    return b"%x" % len(payload) + extension + b"\r\n" + payload + b"\r\n"


def fixed(body, head=SSE):
    return head + b"Content-Length: %d\r\n\r\n" % len(body) + body


def delta(text=None, finish=None, calls=None):
    change = {"content": text}
    if calls is not None:
        change["tool_calls"] = calls
    return frame({"choices": [{"index": 0, "delta": change, "finish_reason": finish}]})


def regular(text="OK", usage=USAGE, calls=None, finish="stop"):
    message = {"role": "assistant", "content": text}
    if calls is not None:
        message["tool_calls"] = calls
    return encode({"choices": [{"index": 0, "message": message, "finish_reason": finish}],
                   "usage": usage})


def as_json(body):
    return fixed(body, HEAD + b"Content-Type: application/json; charset=utf-8\r\n")


def request(conn, port, settings):
    wire = bytearray()
    while b"\r\n\r\n" not in wire:
        part = conn.recv(16384)
        assert part and len(wire) < 32768
        wire.extend(part)
    head, body = wire.split(b"\r\n\r\n", 1)
    start, *lines = head.decode("ascii").split("\r\n")
    assert start == "POST /v1/chat/completions HTTP/1.1"
    headers = dict(line.split(": ", 1) for line in lines)
    assert len(headers) == len(lines)
    assert headers["Host"] == f"127.0.0.1:{port}"
    assert headers["Connection"] == "close"
    assert headers["Content-Type"] == "application/json"
    assert headers.get("Authorization") == ("Bearer " + TOKEN if settings.get("auth") else None)
    length = int(headers["Content-Length"])
    assert 0 < length < 1048576
    while len(body) < length:
        part = conn.recv(16384)
        assert part
        body.extend(part)
    assert len(body) == length and TOKEN.encode() not in body
    expected = {"model": "fixture-v1", "max_tokens": 16, "stream": True,
                "stream_options": {"include_usage": True},
                "messages": [{"role": "user", "content": "Return OK 🌍"}]}
    if settings.get("large"):
        expected["messages"][0]["content"] = "0123456789abcdef" * 16384
    if settings.get("tools"):
        expected["tools"] = [{"type": "function", "function": {
            "name": "read_file", "parameters": {"type": "object"}}}]
    assert json.loads(body) == expected


class Driver:
    def __init__(self, binary, errors):
        self.proc = subprocess.Popen([str(binary)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=errors)
        self.queue = queue.Queue()
        self.count = 0
        self.timings = {}
        self.reader = threading.Thread(target=self.read_lines, daemon=True)
        self.reader.start()

    def read_lines(self):
        for line in self.proc.stdout:
            self.queue.put(line)
        self.queue.put(None)

    def read(self):
        line = self.queue.get(timeout=10)
        assert line, "native driver exited early"
        assert TOKEN.encode() not in line
        return json.loads(line)

    def close(self):
        self.proc.stdin.close()
        try:
            assert self.proc.wait(timeout=4) == 0
        finally:
            if self.proc.poll() is None:
                self.proc.kill()
                self.proc.wait()

    def case(self, label, reply=None, status="completed", *, error=None, text=None,
             deltas=None, usage=..., calls=None, refused=False, **settings):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
            if refused:
                # A bound, non-listening socket can silently drop SYNs on macOS.
                listener.close()
            else:
                listener.listen(1)
                listener.settimeout(4)
            self.proc.stdin.write(encode(dict(settings, port=port)) + b"\n")
            self.proc.stdin.flush()
            observed = []
            if reply is None:
                result = self.read()
            else:
                with listener.accept()[0] as conn:
                    conn.settimeout(4)
                    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    request(conn, port, settings)
                    if callable(reply):
                        reply(conn, self, observed)
                    else:
                        conn.sendall(reply)
                        conn.shutdown(socket.SHUT_WR)
                    while True:
                        result = self.read()
                        if "delta" not in result:
                            break
                        observed.append(result["delta"])
                    try:
                        assert conn.recv(1) == b"", label
                    except ConnectionResetError:
                        pass
            assert result.get("status") == status, (label, result)
            assert result["dispatched"] == (reply is not None), (label, result)
            if error is not None:
                assert result["error"] == error, (label, result)
            if status == "completed":
                assert result["error"] == ""
                assert result["text"] == "".join(observed), label
            else:
                assert result["error"] and not result["calls"] and not result["text"], label
            if text is not None:
                assert result["text"] == text, label
            if deltas is not None:
                assert observed == deltas, (label, observed)
            if usage is not ...:
                assert result["usage"] == usage, (label, result)
            if calls is not None:
                assert result["calls"] == calls, label
            assert TOKEN not in "".join(observed)
            self.count += 1
            return result


def split_response(conn, driver, observed):
    # First credit is impossible if the client waits for a whole chunk/body.
    prefix = b"\xef\xbb\xbf: comment\r\n\r\n" + delta("O")
    tail = delta("世🌍K", "stop") + frame({"choices": [], "usage": USAGE}) + DONE
    line = b"%x;foo=\"bar\"\r\n" % (len(prefix) + len(tail))
    for segment in (CHUNKED[:11], CHUNKED[11:-1], CHUNKED[-1:], line[:3], line[3:], prefix):
        conn.sendall(segment)
        time.sleep(0.003)
    assert driver.read() == {"delta": "O"}
    observed.append("O")
    # Split multibyte scalars inside the same HTTP chunk.
    at = tail.index("世".encode())
    for segment in (tail[:at + 1], tail[at + 1:at + 5], tail[at + 5:], b"\r", b"\n0\r\n",
                    b"X-Trailer: o", b"k\r\n\r\n"):
        conn.sendall(segment)
        time.sleep(0.004)
    # Keep the socket open. A complete framed reply must finish without EOF.


def stall(conn, _driver, _observed):
    conn.sendall(CHUNKED + chunk(delta("O") + frame({"choices": [], "usage": USAGE})))


def silent(_conn, _driver, _observed):
    pass


def check_success(d):
    d.case("incremental", split_response, text="O世🌍K", deltas=["O", "世🌍K"],
           usage=RECEIPT, auth=True)
    body = delta("O") + delta("K", "stop") + frame({"choices": [], "usage": USAGE}) + DONE
    d.case("fixed SSE", fixed(body), text="OK", usage=RECEIPT)
    d.case("close SSE", SSE + b"\r\n" + body, text="OK", usage=RECEIPT)
    d.case("SSE untyped", HEAD + b"\r\n" + body, text="OK")
    d.case("byte chunks", CHUNKED + b"".join(chunk(bytes([x])) for x in
           delta("日本語🌍", "stop") + DONE) + b"0\r\n\r\n", text="日本語🌍", usage=None)
    d.case("multiline", fixed(b'event: message\rdata: {"choices":\r'
           b'data: [{"delta":{"content":"OK"},"finish_reason":"stop"}]}\r\rdata: [DONE]\r\r'), text="OK")
    d.case("llama.cpp", fixed(frame({"choices": [{"delta": {"role": "assistant"}}]})
           + delta("OK") + frame({"choices": [{"delta": {}, "finish_reason": "stop"}],
             "usage": {"prompt_tokens": 7, "completion_tokens": 2}}) + DONE),
           text="OK", usage=dict(RECEIPT, cost=None))
    early = frame({"choices": [{"delta": {"content": "O"}}], "usage": USAGE})
    d.case("stale partial usage", fixed(early + delta("K", "stop") + DONE), text="OK", usage=None)
    d.case("finish metadata", fixed(early + delta(finish="stop") + DONE), text="O", usage=RECEIPT)
    for kind, final in [("null delta", {"delta": None}), ("omitted delta", {})]:
        d.case(kind, fixed(early + frame({"choices": [dict(final, finish_reason="stop")]}) + DONE),
               text="O", usage=RECEIPT)
    short = d.case("generation cap", as_json(regular(finish="length")), text="OK", usage=RECEIPT)
    assert short["finish"] == "length"
    d.case("updated usage", fixed(early + delta("K", "stop") + frame({"choices": [],
           "usage": dict(USAGE, completion_tokens=3, cost=0.000043)}) + DONE),
           text="OK", usage=dict(RECEIPT, completion=3, cost=43))
    d.case("usage rollback", fixed(early + frame({"choices": [], "usage": dict(USAGE,
           completion_tokens=1)}) + DONE), "unknown", error="invalid_usage")
    d.case("regular JSON", as_json(regular()), text="OK", deltas=["OK"], usage=RECEIPT)
    d.case("segmented upload", as_json(regular()), text="OK", large=True, usage=RECEIPT)
    d.case("HTTP/1.0 JSON", b"HTTP/1.0 200 OK\r\n\r\n" + regular(), text="OK")
    d.case("chunked JSON", HEAD + b"Transfer-Encoding: chunked\r\n\r\n"
           + chunk(regular()) + b"0\r\n\r\n", text="OK")
    d.case("consistent total", as_json(regular(usage=dict(USAGE, total_tokens=9))),
           text="OK", usage=RECEIPT)
    d.case("consistent SSE total", fixed(delta("OK", "stop") + frame({"choices": [],
           "usage": dict(USAGE, total_tokens=9)}) + DONE), text="OK", usage=RECEIPT)
    d.case("inconsistent SSE total", fixed(delta("OK", "stop") + frame({"choices": [],
           "usage": dict(USAGE, total_tokens=8)}) + DONE), "unknown", error="invalid_usage",
           usage=None)
    d.case("missing usage", as_json(regular(usage=None)), usage=None)
    d.case("known zero", as_json(regular(usage=dict(USAGE, cost=0))), usage=dict(RECEIPT, cost=0))
    d.case("round once", as_json(regular(usage=dict(USAGE, cost=0.0000005))),
           usage=dict(RECEIPT, cost=1))
    d.case("micro", as_json(regular(usage=dict(USAGE, cost=None, cost_micro_usd=42))),
           usage=RECEIPT)
    d.case("credential prefix", fixed(delta("test-only-") + delta("credential-ab")
           + delta("x") + delta("test-", "stop") + DONE), auth=True,
           text="test-only-credential-abxtest-")


def check_cumulative_cost(d):
    def sample(n, **bill):
        return frame({"choices": [], "usage": dict(prompt_tokens=1, completion_tokens=n, **bill)})

    first = delta("OK", "stop") + sample(1, cost_micro_usd=100)
    gap = first + sample(2)
    for start in (first, gap, gap + sample(3) + sample(4, cost=None)):
        d.case("decreasing bill", fixed(start + sample(5, cost_micro_usd=1) + DONE),
               "unknown", error="invalid_usage")
    d.case("rollback across units", fixed(gap + sample(3, cost=0.000099) + DONE),
           "unknown", error="invalid_usage")
    for cost in (100, 101, None):
        last = sample(3) if cost is None else sample(3, cost_micro_usd=cost)
        d.case("final usage after a gap", fixed(gap + last + DONE), text="OK",
               usage={"prompt": 1, "completion": 3, "cost": cost})
    d.case("same counters without a price", fixed(first + sample(1) + DONE),
           usage={"prompt": 1, "completion": 1, "cost": None})


def check_tools(d):
    first = {"id": "call_1", "type": "function",
             "function": {"name": "read_file", "arguments": '{"path":"README"}'}}
    second = {"id": "call_2", "type": "function",
              "function": {"name": "read_file", "arguments": '{"path":"other"}'}}
    expected = [{"id": call["id"], **call["function"]} for call in (first, second)]
    d.case("regular tools", as_json(regular(None, calls=[first, second], finish="tool_calls")),
           tools=True, calls=expected)
    pieces = [
        delta(calls=[dict(first, index=0, function={"name": "read_", "arguments": '{"path"'}),
                     dict(second, index=1, function={"name": "read_file", "arguments": '{"path":'})]),
        delta(calls=[{"index": 1, "function": {"arguments": '"other"}'}}]),
        delta(calls=[{"index": 0, "function": {"name": "file", "arguments": ':"README"}'}}]),
        delta(finish="tool_calls"), DONE]
    d.case("interleaved tool fragments", fixed(b"".join(pieces)), tools=True, calls=expected)
    for label, calls, reason in [
        ("duplicate id", [first, first], "tool_calls"),
        ("tool truncation", [first], "length"),
        ("tool mismatch", [first], "stop"),
        ("unknown tool", [dict(first, function={"name": "write", "arguments": "{}"})],
         "tool_calls"),
        ("malformed args", [dict(first, function={"name": "read_file", "arguments": "{"})],
         "tool_calls"),
        ("wrong args", [dict(first, function={"name": "read_file", "arguments": "[]"})],
         "tool_calls"),
        ("overlong args", [dict(first, function={"name": "read_file",
          "arguments": '{"x":"' + "a" * 65536 + '"}'})], "tool_calls")]:
        d.case(label, as_json(regular(None, calls=calls, finish=reason)), "unknown", tools=True)
    d.case("disabled tools", as_json(regular(None, calls=[first], finish="tool_calls")),
           "unknown", error="unexpected_tool")
    for label, calls in [("sparse", [dict(first, index=1)]), ("missing index", [first]),
                         ("duplicate index", [dict(first, index=0), dict(second, index=0)])]:
        d.case(label, fixed(delta(calls=calls, finish="tool_calls") + DONE), "unknown",
               error="invalid_tool_index", tools=True)


def check_failures(d):
    ok = delta("ok", "stop") + DONE
    for label, payload in [
        ("no status", b""), ("header truncation", HEAD), ("bare LF", b"HTTP/1.1 200 OK\n\n"),
        ("wrong length", SSE + b"Content-Length: 1024\r\n\r\n" + ok),
        ("mixed framing", SSE + b"Content-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n"),
        ("duplicate length", fixed(ok, SSE + b"Content-Length: %d\r\n" % len(ok))),
        ("duplicate mime", fixed(ok, SSE + b"Content-Type: application/json\r\n")),
        ("encoding", fixed(ok, SSE + b"Content-Encoding: gzip\r\n")),
        ("transfer coding", SSE + b"Transfer-Encoding: gzip, chunked\r\n\r\n"),
        ("bad chunk", CHUNKED + b"G\r\n"), ("large chunk", CHUNKED + b"800001\r\n"),
        ("bad chunk terminator", CHUNKED + b"1\r\nx!\n"),
        ("missing zero chunk", CHUNKED + chunk(ok)),
        ("trailer truncation", CHUNKED + chunk(ok) + b"0\r\nX: y\r\n"),
        ("forbidden trailer", CHUNKED + chunk(ok) + b"0\r\nContent-Length: 0\r\n\r\n"),
        ("overlong declared", SSE + b"Content-Length: 8388609\r\n\r\n"),
        ("overlong header", HEAD + b"X-Long: " + b"x" * 9000 + b"\r\n\r\n"),
        ("missing done", fixed(delta("ok", "stop"))), ("done only", fixed(DONE)),
        ("missing finish", fixed(delta("ok") + DONE)),
        ("regular missing finish", as_json(regular(finish=None))),
        ("truncated done", fixed(delta("ok", "stop") + DONE[:-1])),
        ("after done", fixed(ok + delta("extra"))), ("duplicate done", fixed(ok + DONE)),
        ("after finish", fixed(delta("ok", "stop") + delta("extra") + DONE)),
        ("invalid utf8", fixed(b'data: {"choices":[{"delta":{"content":"\xf0\xff"}}]}\n\n' + DONE)),
        ("error frame", fixed(frame({"error": {"message": TOKEN}}) + DONE)),
        ("bad JSON", as_json(b'{"choices": [}')), ("duplicate key", as_json(b'{"x":1,"x":2}')),
        ("exponent", as_json(regular().replace(b"4.2e-05", b"1e100000"))),
        ("number width", as_json(b'{"n":' + b"9" * 97 + b"}")),
        ("too deep", as_json(b"[" * 65 + b"0" + b"]" * 65)),
        ("choice index", fixed(frame({"choices": [{"index": 1, "delta": {"content": "x"}}]}) + DONE)),
        ("ambiguous choices", fixed(frame({"choices": [{}, {}]}) + DONE)),
        ("oversize event", fixed(b"data: " + b"x" * 524288 + b"\n\n" + DONE))]:
        d.case(label, payload, "unknown")
    for label, usage in [
        ("low total", dict(USAGE, total_tokens=8)),
        ("high total", dict(USAGE, total_tokens=10)),
        ("null total", dict(USAGE, total_tokens=None)),
        ("fractional total", dict(USAGE, total_tokens=9.1)),
        ("string total", dict(USAGE, total_tokens="9")),
        ("negative tokens", dict(USAGE, prompt_tokens=-1)),
        ("missing tokens", {"prompt_tokens": 7}),
        ("decimal tokens", dict(USAGE, completion_tokens=2.5)),
        ("negative cost", dict(USAGE, cost=-1)),
        ("conflicting costs", dict(USAGE, cost_micro_usd=0)),
        ("impossible cache", dict(USAGE, prompt_tokens_details={"cached_tokens": 8}))]:
        d.case(label, as_json(regular(usage=usage)), "unknown", error="invalid_usage")
    d.case("HTTP error", b"HTTP/1.1 401 Unauthorized\r\n\r\n" + TOKEN.encode(), "failed",
           error="http_401", auth=True, deltas=[])
    d.case("redirect", b"HTTP/1.1 302 Found\r\nLocation: https://invalid.example\r\n\r\n",
           "failed", error="http_302", auth=True)
    d.case("token reflection", fixed(delta(TOKEN[:5]) + delta(TOKEN[5:17]) +
           delta(TOKEN[17:], "stop") + DONE), "unknown", auth=True,
           error="credential_echo", deltas=[])
    d.case("callback failure", as_json(regular()), "unknown", auth=True,
           callbackError=True, error="delta_callback_failed", usage=RECEIPT)
    d.case("header injection", status="failed", badToken=True, error="invalid_provider_config")
    d.case("invalid budget", status="failed", maxTokens=0, error="invalid_request")
    d.case("oversized request", status="failed", oversized=True, timeout=8000, error="request_too_large")
    d.case("connect refused", status="failed", refused=True, error="connect_failed")
    d.case("pre-cancel", status="stopped", cancel=0, error="cancelled")


def check_run_guard(d):
    tool = {"id": "call_1", "type": "function",
            "function": {"name": "read_file", "arguments": "{}"}}
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        listener.listen(2)
        listener.settimeout(4)
        settings = dict(guard=True, auth=True, tools=True, port=port)
        for cut in range(1, len(TOKEN) + 1):
            blocked = cut < len(TOKEN)
            retained = TOKEN[:cut] if blocked else TOKEN[:-1]
            tail = TOKEN[cut:] if blocked else "X🌍test-"
            first = as_json(regular("visible " + retained, calls=[tool], finish="tool_calls"))
            second = fixed(delta(tail, "stop") + DONE)
            d.proc.stdin.write(encode(settings) + b"\n")
            d.proc.stdin.flush()
            for reply in (first, second):
                with listener.accept()[0] as peer:
                    peer.settimeout(4)
                    request(peer, port, settings)
                    peer.sendall(reply)
                    peer.shutdown(socket.SHUT_WR)
                    assert peer.recv(1) == b""
                d.count += 1
            answer = d.read()
            assert answer["intermediate"] == "visible " and answer["closed"]
            if blocked:
                assert answer["status"] == "unknown" and answer["error"] == "delta_callback_failed"
                assert answer["visible"] == "visible " and not answer["flushed"]
            else:
                assert answer["status"] == "completed" and answer["flushed"]
                assert answer["visible"] == "visible " + retained + tail


def check_stalls(d):
    for label, response, expected, settings, nominal, usage in [
        ("silent cancel", silent, "stopped", {"cancel": 120}, 120, None),
        ("silent timeout", silent, "timeout", {"timeout": 140}, 140, None),
        ("partial cancel", stall, "stopped", {"cancel": 150}, 150, RECEIPT),
        ("partial timeout", stall, "timeout", {"timeout": 160}, 160, RECEIPT)]:
        result = d.case(label, response, expected, usage=usage, **settings)
        assert nominal <= result["elapsed"] < nominal + 500, label
        d.timings[label] = result["elapsed"]
    d.case("reuse after cancellation", as_json(regular()), text="OK", usage=RECEIPT)


def check_capacity(d, pressure):
    # A synchronized set of live readers is independent of TCP timing. The
    # optional variant substitutes one pending native write for one live reader.
    with ExitStack() as peers, socket.socket() as server:
        if pressure:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)
        server.bind(("127.0.0.1", 0))
        server.listen(64)
        server.settimeout(5)
        port = server.getsockname()[1]
        if pressure:
            d.proc.stdin.write(encode(dict(port=port, pressure=True,
                                          timeout=5000, cancel=750)) + b"\n")
            d.proc.stdin.flush()
            upload = peers.enter_context(server.accept()[0])
            result = d.read()
            assert result["status"] == "stopped" and result["dispatched"]
            d.count += 1
        cmd = encode(dict(port=port, capacity=True, onePending=pressure, timeout=7000)) + b"\n"
        d.proc.stdin.write(cmd)
        d.proc.stdin.flush()
        active = []
        for _ in range(31 if pressure else 32):
            conn = peers.enter_context(server.accept()[0])
            conn.settimeout(4)
            request(conn, port, {})
            active.append(conn)
        d.proc.stdin.write(b"probe\n")
        d.proc.stdin.flush()
        busy = d.read()
        assert busy == {"error": "provider_busy", "dispatched": False, "stopped": len(active)}
        for conn in active:
            assert conn.recv(1) == b""
        d.count += len(active) + 1
        if pressure:
            # Drain only after cancellation. The final byte was never queued.
            upload.settimeout(5)
            raw = bytearray()
            while True:
                part = upload.recv(65536)
                if not part:
                    break
                raw.extend(part)
                assert len(raw) < 4 * 1024 * 1024 + 8192
            head, body = raw.split(b"\r\n\r\n", 1)
            length = next(int(line.split(b":")[1]) for line in head.split(b"\r\n")
                          if line.startswith(b"Content-Length:"))
            assert 0 < len(body) < length
    d.case("capacity recovery", as_json(regular()), text="OK", usage=RECEIPT)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path,
                        help="reuse a previously compiled provider_test executable")
    parser.add_argument("--backpressure", action="store_true",
                        help="also saturate admission with one stalled 4 MiB upload and 31 quiet readers")
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("test assertions require Python without -O")
    binary = args.binary
    if not binary:
        subprocess.run(["lake", "build", "provider_test"], cwd=NATIVE, check=True)
        binary = NATIVE / ".lake/build/bin/provider_test"
    with tempfile.TemporaryFile() as errors:
        driver = Driver(binary.resolve(), errors)
        try:
            boundaries = driver.read()["boundaries"]
            assert boundaries > 100
            check_success(driver)
            check_cumulative_cost(driver)
            check_tools(driver)
            check_failures(driver)
            check_run_guard(driver)
            check_stalls(driver)
            check_capacity(driver, False)
            if args.backpressure:
                check_capacity(driver, True)
        finally:
            driver.close()
        errors.seek(0)
        assert not errors.read(), "unexpected stderr from native provider"
    print(json.dumps({"loopback_cases": driver.count, "boundaries": boundaries, "stall_ms": driver.timings,
                      "driver_stderr_bytes": 0}, sort_keys=True))


if __name__ == "__main__":
    main()
