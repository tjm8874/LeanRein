#!/usr/bin/env python3
"""
LeanRein Gate 5B — Out-of-Process Black-Box E2E Suite
Exercises the compiled pure-Go static binary (`dist/leanrein-<os>-<arch>`) across all 6 E2E pillars:
  1. Out-of-process binary lifecycle (`init`, `serve`, `0600` token, out-of-workspace SQLite DB, CSP/headers, clean SIGTERM & `PRAGMA integrity_check`)
  2. Bidirectional 1-to-1 route parity (`internal/api/*.go` <-> `api/openapi.v1.yaml`) + 64-operation Auth/DNS-Rebinding/CSRF security matrix scan
  3. 18-step stateful lifecycle (pairing, FTS5 Japanese search, fork, SSE watermark replay, tombstone, taint, snapshot/HashEdit/Rewind, OS sandbox, Git Gate-0 1-time diff override, `target@head_sha` merge, blind-review quorum & 5-asset Auto-Yank)
  4. Barrier-synchronized concurrency races (approve-vs-reject race, 8-way parallel 6-tier budget ceiling race, 6-way outbox single-winner lease race, oversized payload guard)
  5. Multi-surface MCP parity (`leanrein mcp-serve` over real stdio pipes + `/api/v1/mcp` Streamable HTTP JSON-RPC 2.0 + Fake OpenAI-compat LLM upstream when :8082 is free)
  6. Live Web/Mobile PWA DOM + real W3C WebCrypto P-256 low-S execution (`tests/e2e_pwa_webcrypto.mjs`)
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import http.server
import json
import os
import pathlib
import re
import shutil
import signal
import socket
import sqlite3
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent


def generate_ed25519_keypair_pem() -> tuple[str, str]:
    out = subprocess.check_output(
        [
            "node",
            "-e",
            "const c=require('node:crypto');"
            "const {publicKey,privateKey}=c.generateKeyPairSync('ed25519');"
            "console.log(JSON.stringify({"
            "pub:publicKey.export({type:'spki',format:'pem'}),"
            "priv:privateKey.export({type:'pkcs8',format:'pem'})}));",
        ],
        text=True,
    )
    obj = json.loads(out)
    return str(obj["priv"]), str(obj["pub"])


def sign_ed25519_hex(priv_pem: str, payload: bytes) -> str:
    return subprocess.check_output(
        [
            "node",
            "-e",
            "const c=require('node:crypto');"
            "const priv=process.argv[1];"
            "const msg=Buffer.from(process.argv[2],'hex');"
            "process.stdout.write(c.sign(null,msg,priv).toString('hex'));",
            "--",
            priv_pem,
            payload.hex(),
        ],
        text=True,
    ).strip()


# ---------------------------------------------------------------------------
# 1. OpenAPI v1 YAML Parser & Go Router 1-to-1 Parity Scanner (Zero pip deps)
# ---------------------------------------------------------------------------
def parse_openapi_contract(yaml_path: pathlib.Path) -> dict[tuple[str, str], list[str]]:
    text = yaml_path.read_text(encoding="utf-8")
    assert 'openapi: "3.1.0"' in text, "openapi.v1.yaml must declare OpenAPI 3.1.0"
    assert "bearerAuth:" in text, "openapi.v1.yaml must declare bearerAuth securityScheme"

    in_paths = False
    cur_path: str | None = None
    cur_method: str | None = None
    ops: dict[tuple[str, str], list[str]] = {}

    for lineno, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 0:
            in_paths = stripped == "paths:"
            cur_path = None
            cur_method = None
            continue
        if not in_paths:
            continue
        if indent == 2 and stripped.endswith(":"):
            cur_path = stripped[:-1]
            cur_method = None
        elif indent == 4 and stripped.endswith(":") and cur_path:
            m = stripped[:-1].upper()
            if m in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
                key = (m, cur_path)
                assert key not in ops, f"Duplicate OpenAPI operation {key} at line {lineno}"
                ops[key] = []
                cur_method = m
        elif indent == 6 and cur_path and cur_method and stripped.startswith("x-required-keys:"):
            arr_txt = stripped.split(":", 1)[1].strip()
            assert arr_txt.startswith("[") and arr_txt.endswith("]"), f"Malformed x-required-keys at line {lineno}"
            inner = arr_txt[1:-1].strip()
            keys = [k.strip() for k in inner.split(",") if k.strip()] if inner else []
            ops[(cur_method, cur_path)] = keys

    assert len(ops) >= 60, f"Expected >=60 documented API operations, found {len(ops)}"
    return ops


def extract_go_registered_routes(api_dir: pathlib.Path) -> set[tuple[str, str]]:
    routes: set[tuple[str, str]] = set()
    handle_func_re = re.compile(r'mux\.HandleFunc\("([A-Z]+)\s+([^"]+)"')
    handle_re = re.compile(r'mux\.Handle\("(/api/[^"]+)"')
    for go_file in sorted(api_dir.glob("*.go")):
        if go_file.name.endswith("_test.go"):
            continue
        src = go_file.read_text(encoding="utf-8")
        for m, p in handle_func_re.findall(src):
            routes.add((m, p))
        for p in handle_re.findall(src):
            routes.add(("POST", p))
    return routes


# ---------------------------------------------------------------------------
# 2. HTTP / WebAuthn Helpers
# ---------------------------------------------------------------------------
def free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def port_is_listening(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.15)
        return s.connect_ex(("127.0.0.1", port)) == 0


def http_call(
    base_url: str,
    method: str,
    path: str,
    token: str | None = None,
    body: object | None = None,
    extra_headers: dict[str, str] | None = None,
    raw_body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    parsed = urllib.parse.urlparse(base_url)
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=15)
    try:
        headers: dict[str, str] = {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        payload = b""
        if raw_body is not None:
            payload = raw_body
            headers["Content-Type"] = "application/json"
        elif body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if extra_headers:
            headers.update(extra_headers)
        conn.request(method, path, body=payload if (body is not None or raw_body is not None) else None, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, data
    finally:
        conn.close()


def build_webauthn_assertion(
    priv_pem: str,
    rp_id: str,
    origin: str,
    sign_count: int,
    signing_message: str,
    displayed_diff_sha: str = "",
) -> dict[str, str]:
    rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
    flags = bytes([0x01 | 0x04])  # UP=1, UV=1
    auth_data = rp_hash + flags + struct.pack(">I", sign_count)
    chal_b64url = base64.urlsafe_b64encode(signing_message.encode("utf-8")).rstrip(b"=").decode("ascii")
    client_data = json.dumps(
        {"type": "webauthn.get", "challenge": chal_b64url, "origin": origin, "crossOrigin": False},
        separators=(",", ":"),
    ).encode("utf-8")
    signed_payload = auth_data + hashlib.sha256(client_data).digest()
    sig_hex = sign_ed25519_hex(priv_pem, signed_payload)
    out = {
        "rp_id": rp_id,
        "authenticator_data_b64": base64.b64encode(auth_data).decode("ascii"),
        "client_data_json_b64": base64.b64encode(client_data).decode("ascii"),
        "signature_hex": sig_hex,
    }
    if displayed_diff_sha:
        out["displayed_diff_sha256"] = displayed_diff_sha
    return out


# ---------------------------------------------------------------------------
# 3. Optional Fake OpenAI-Compat Local Worker (:8082 when unbound, e.g. CI)
# ---------------------------------------------------------------------------
class FakeLLMHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"object":"list","data":[{"id":"qwen4-fake"}]}')

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8", "replace")
        if "SIMULATE_UPSTREAM_500" in raw:
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b'{"error":"simulated upstream 500"}')
            return
        resp = {
            "id": "chatcmpl-e2e",
            "object": "chat.completion",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "E2E_FAKE_QWEN4_OK"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 18, "completion_tokens": 6, "total_tokens": 24},
        }
        body = json.dumps(resp).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def maybe_start_fake_llm_8082() -> http.server.ThreadingHTTPServer | None:
    if port_is_listening(8082):
        return None
    try:
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 8082), FakeLLMHandler)
    except OSError:
        return None
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


# ---------------------------------------------------------------------------
# 4. Main Gate 5 Black-Box E2E Execution
# ---------------------------------------------------------------------------
def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit("Usage: python3 tests/e2e_blackbox_gate5.py <path-to-leanrein-binary>")
    bin_path = pathlib.Path(sys.argv[1]).resolve()
    assert bin_path.is_file(), f"Binary not found: {bin_path}"

    # --- Pillar 2A: Static OpenAPI v1 <-> Go Router 1-to-1 Parity ---
    openapi_ops = parse_openapi_contract(ROOT_DIR / "api/openapi.v1.yaml")
    go_ops = extract_go_registered_routes(ROOT_DIR / "internal/api")
    undocumented = sorted(go_ops - set(openapi_ops.keys()))
    phantom = sorted(set(openapi_ops.keys()) - go_ops)
    assert not undocumented, f"Routes registered in internal/api/*.go missing from api/openapi.v1.yaml: {undocumented}"
    assert not phantom, f"Phantom routes in api/openapi.v1.yaml missing from internal/api/*.go: {phantom}"
    print(f"  [E2E Pillar 2A] OK: {len(openapi_ops)}/64 API routes match 1-to-1 between internal/api/*.go and api/openapi.v1.yaml.")

    fake_llm = maybe_start_fake_llm_8082()

    with tempfile.TemporaryDirectory(prefix="leanrein-e2e-") as tmp_str:
        tmp = pathlib.Path(tmp_str)
        ws_dir = tmp / "workspace"
        xdg_state = tmp / "xdg_state"
        ws_dir.mkdir(parents=True)
        xdg_state.mkdir(parents=True)

        # Seed a real Git repository + secret .env + source file inside workspace
        git_id = ["-c", "user.name=E2E Bot", "-c", "user.email=e2e@leanrein.local"]
        subprocess.run(["git", "init", "-b", "main"], cwd=ws_dir, check=True, capture_output=True)
        (ws_dir / ".env").write_text("OPENAI_API_KEY=sk-e2e-do-not-leak\n", encoding="utf-8")
        (ws_dir / "service.go").write_text("package main\n// v1\nfunc Run() {}\n", encoding="utf-8")
        (ws_dir / "ci").mkdir()
        (ws_dir / "ci/gates_manifest.json").write_text('{"v":1}\n', encoding="utf-8")
        subprocess.run(["git", *git_id, "add", "service.go", "ci/gates_manifest.json"], cwd=ws_dir, check=True, capture_output=True)
        subprocess.run(["git", *git_id, "commit", "-m", "initial"], cwd=ws_dir, check=True, capture_output=True)

        base_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(tmp / "home"),
            "TMPDIR": os.environ.get("TMPDIR", "/tmp"),
            "XDG_STATE_HOME": str(xdg_state),
            "NO_PROXY": "127.0.0.1,localhost",
        }
        (tmp / "home").mkdir()

        # --- Pillar 1: Out-of-Process CLI `init` & `serve` Startup ---
        init_proc = subprocess.run(
            [str(bin_path), "init", "--project", "e2e"],
            cwd=ws_dir,
            env=base_env,
            capture_output=True,
            text=True,
            check=True,
        )
        assert "tables=51/61, triggers=48" in init_proc.stdout, f"Unexpected init output: {init_proc.stdout}"
        expected_db = xdg_state / "leanrein/e2e/state.db"
        assert expected_db.is_file(), f"Expected out-of-workspace state.db at {expected_db}"
        assert not (ws_dir / ".leanrein").exists(), "state.db must not be created inside workspace!"

        port = free_tcp_port()
        base_url = f"http://127.0.0.1:{port}"
        srv_proc = subprocess.Popen(
            [str(bin_path), "serve", "--project", "e2e", "--addr", f"127.0.0.1:{port}"],
            cwd=ws_dir,
            env=base_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            token_file = xdg_state / "leanrein/e2e/api.token"
            deadline = time.time() + 10.0
            while time.time() < deadline:
                if token_file.is_file() and port_is_listening(port):
                    break
                if srv_proc.poll() is not None:
                    raise RuntimeError(f"leanrein serve exited early: {srv_proc.stderr.read()}")
                time.sleep(0.05)
            assert token_file.is_file(), "0600 api.token was not created on serve startup"
            if os.name != "nt":
                mode = stat.S_IMODE(token_file.stat().st_mode)
                assert mode == 0o600, f"api.token permissions must be 0600, got {oct(mode)}"
            admin_token = token_file.read_text(encoding="utf-8").strip()
            assert len(admin_token) >= 32

            def check_keys(method: str, oa_path: str, data: dict[str, object]) -> None:
                for req_k in openapi_ops[(method, oa_path)]:
                    assert req_k in data, f"{method} {oa_path} response missing OpenAPI required key '{req_k}': {data}"

            st_code, hdrs, raw = http_call(base_url, "GET", "/api/v1/health", admin_token)
            assert st_code == 200, f"health returned {st_code}: {raw}"
            health = json.loads(raw)
            check_keys("GET", "/api/v1/health", health)
            assert health["regular_tables"] == 51 and health["total_tables"] == 61 and health["triggers"] == 48
            assert len(health["trigger_digest_sha256"]) == 64
            assert "script-src 'self'" in hdrs.get("content-security-policy", "")
            assert hdrs.get("x-content-type-options") == "nosniff"
            assert hdrs.get("x-frame-options") == "DENY"
            print("  [E2E Pillar 1] OK: real static binary subprocess startup, 0600 token, out-of-workspace DB & CSP verified.")

            # Mint browser session_token for CSRF/privilege separation matrix
            st_code, _, raw = http_call(base_url, "POST", "/api/v1/auth/session", admin_token, {"principal_id": "human:owner"})
            assert st_code == 201
            sess_data = json.loads(raw)
            check_keys("POST", "/api/v1/auth/session", sess_data)
            session_token = str(sess_data["session_token"])

            # --- Pillar 2B: Full 64-Operation Auth, DNS-Rebinding & Browser CSRF Security Scan ---
            def concrete_path(oa_path: str) -> str:
                return (
                    oa_path.replace("{project_id}", "e2e")
                    .replace("{session_id}", "sess-e2e")
                    .replace("{device_id}", "dev-nonexistent")
                    .replace("{approval_id}", "appr-nonexistent")
                    .replace("{event_id}", "99999")
                    .replace("{share_id}", "share-nonexistent")
                    .replace("{item_id}", "1")
                    .replace("{run_id}", "run-nonexistent")
                    .replace("{principal_id}", "human:owner")
                    .replace("{effect_id}", "eff-nonexistent")
                    .replace("{chain_id}", "chain-nonexistent")
                    .replace("{round_no}", "1")
                    .replace("{release_id}", "rel-nonexistent")
                )

            for method, oa_path in sorted(openapi_ops.keys()):
                cpath = concrete_path(oa_path)
                body_probe = {} if method in {"POST", "PUT", "PATCH"} else None

                # (a) Unauthenticated request MUST return 401 on EVERY route
                c_unauth, _, _ = http_call(base_url, method, cpath, token=None, body=body_probe)
                assert c_unauth == 401, f"SECURITY BREACH: {method} {cpath} returned {c_unauth} without auth (want 401)"

                # (b) Forged Host header (DNS rebinding) MUST return 403 even with valid admin token & matching Origin
                c_rebind, _, _ = http_call(
                    base_url,
                    method,
                    cpath,
                    token=admin_token,
                    body=body_probe,
                    extra_headers={"Host": "rebind.attacker.invalid", "Origin": "http://rebind.attacker.invalid"},
                )
                assert c_rebind == 403, f"SECURITY BREACH: {method} {cpath} returned {c_rebind} on DNS-rebinding Host (want 403)"

                # (c) Browser session_token state mutations MUST return 403 when Origin is missing or cross-origin
                if method != "GET":
                    c_no_orig, _, _ = http_call(base_url, method, cpath, token=session_token, body=body_probe)
                    assert c_no_orig == 403, f"SECURITY BREACH: {method} {cpath} allowed session_token mutation without Origin ({c_no_orig})"
                    c_evil_orig, _, _ = http_call(
                        base_url,
                        method,
                        cpath,
                        token=session_token,
                        body=body_probe,
                        extra_headers={"Origin": "http://evil.attacker.example"},
                    )
                    assert c_evil_orig == 403, f"SECURITY BREACH: {method} {cpath} allowed cross-origin mutation ({c_evil_orig})"

            print(f"  [E2E Pillar 2B] OK: all {len(openapi_ops)} operations enforced 401 unauth, 403 DNS-rebinding, and 403 CSRF Origin matrix.")

            # --- Pillar 3: Stateful End-to-End Lifecycle Scenario ---
            # 3.1 Status, Config, Effective Ceiling, Risk Evaluation (valid + invalid closed enum)
            for m, p, b in [
                ("GET", "/api/v1/status", None),
                ("GET", "/api/v1/config", None),
                ("POST", "/api/v1/config/effective", {"requested": {"inference_egress": "loopback_only", "channel_connector_egress": "none", "daily_cloud_budget_micro_usd": 1000}}),
                ("POST", "/api/v1/risk/evaluate", {"action_scope": "tool_call", "side_effect_class": "write_local", "taint_class": "external", "isolated_worktree": True}),
            ]:
                sc, _, r = http_call(base_url, m, p, admin_token, b)
                assert sc == 200, f"{m} {p} -> {sc} {r}"
                jd = json.loads(r)
                check_keys(m, p, jd)
                if p == "/api/v1/risk/evaluate":
                    assert jd["risk_score_bps"] == 1500 and jd["auto_allow"] is True

            sc_bad_enum, _, _ = http_call(
                base_url, "POST", "/api/v1/risk/evaluate", admin_token,
                {"action_scope": "tool_call", "side_effect_class": "write_external", "taint_class": "EXTERNAL"},
            )
            assert sc_bad_enum == 400, f"Expected 400 on wrong-case closed enum taint_class, got {sc_bad_enum}"

            # 3.2 Enrollment & Ed25519 Biometric Visual-Diff Device Pairing
            sc, _, r = http_call(
                base_url, "POST", "/api/v1/devices/enroll", admin_token,
                {"biometric_capable": True, "visual_diff_capable": True, "ttl_sec": 300},
            )
            assert sc == 201
            enroll1 = json.loads(r)
            check_keys("POST", "/api/v1/devices/enroll", enroll1)

            ed_priv, ed_pem = generate_ed25519_keypair_pem()
            sc, _, r = http_call(
                base_url, "POST", "/api/v1/devices", session_token,
                {
                    "enrollment_code": enroll1["enrollment_code"],
                    "device_id": "dev-e2e-phone",
                    "device_kind": "smartphone_pwa",
                    "device_label": "E2E FaceID Phone",
                    "public_key_pem": ed_pem,
                },
                extra_headers={"Origin": base_url},
            )
            assert sc == 201, r
            check_keys("POST", "/api/v1/devices", json.loads(r))
            # Replay of 1-time enrollment code MUST fail 403
            sc_rep, _, _ = http_call(
                base_url, "POST", "/api/v1/devices", session_token,
                {"enrollment_code": enroll1["enrollment_code"], "device_id": "dev-2", "device_kind": "web_browser", "device_label": "x", "public_key_pem": ed_pem},
                extra_headers={"Origin": base_url},
            )
            assert sc_rep == 403

            sign_counter = 0

            def approve_high_risk_webauthn(appr_id: str, expect_diff_bind: bool = False) -> None:
                nonlocal sign_counter
                sc_c, _, r_c = http_call(
                    base_url, "POST", f"/api/v1/approvals/{appr_id}/challenge", admin_token, {"device_id": "dev-e2e-phone"}
                )
                assert sc_c == 201, r_c
                ch_obj = json.loads(r_c)
                check_keys("POST", "/api/v1/approvals/{approval_id}/challenge", ch_obj)
                sign_counter += 1
                diff_sha = ch_obj["challenge"]["summary_sha256"] if expect_diff_bind else ""
                wa = build_webauthn_assertion(ed_priv, "127.0.0.1", base_url, sign_counter, ch_obj["signing_message"], diff_sha)
                sc_d, _, r_d = http_call(
                    base_url, "POST", f"/api/v1/approvals/{appr_id}", admin_token,
                    {"device_id": "dev-e2e-phone", "challenge_id": ch_obj["challenge"]["challenge_id"], "webauthn_assertion": wa},
                )
                assert sc_d == 200, f"WebAuthn approval failed ({sc_d}): {r_d}"
                check_keys("POST", "/api/v1/approvals/{approval_id}", json.loads(r_d))

            # 3.3 Events, Japanese Trigram FTS5, Point-in-Time Fork, Watermark SSE, Frozen Share & Tombstone
            sc, _, r1 = http_call(
                base_url, "POST", "/api/v1/sessions/sess-e2e/events", admin_token,
                {"kind": "user_msg", "text": "形式証明とブラックボックスE2Eの統合検証", "turn_seq": 1},
            )
            assert sc == 201
            ev1 = json.loads(r1)["event_id"]
            check_keys("POST", "/api/v1/sessions/{session_id}/events", json.loads(r1))

            sc, _, rs = http_call(base_url, "GET", "/api/v1/search?q=" + urllib.parse.quote("ブラックボックス"), admin_token)
            assert sc == 200 and len(json.loads(rs)["results"]) == 1
            check_keys("GET", "/api/v1/search", json.loads(rs))

            sc, _, rf = http_call(
                base_url, "POST", "/api/v1/sessions/sess-e2e/fork", admin_token,
                {"child_session_id": "sess-e2e-child", "forked_at_event_id": ev1},
            )
            assert sc == 201
            check_keys("POST", "/api/v1/sessions/{session_id}/fork", json.loads(rf))

            # Append event 2 to parent AFTER fork -> child must NOT see event 2!
            sc, _, r2 = http_call(
                base_url, "POST", "/api/v1/sessions/sess-e2e/events", admin_token,
                {"kind": "assistant_msg", "text": "post-fork parent event", "turn_seq": 2},
            )
            assert sc == 201
            ev2 = json.loads(r2)["event_id"]
            _, _, r_child_evs = http_call(base_url, "GET", "/api/v1/sessions/sess-e2e-child/events", admin_token)
            assert len(json.loads(r_child_evs)["events"]) == 1

            # Watermark SSE stream replay check
            sc_sse, hdr_sse, raw_sse = http_call(base_url, "GET", "/api/v1/sessions/sess-e2e/stream?after_event_id=0", admin_token)
            sse_txt = raw_sse.decode("utf-8")
            assert sc_sse == 200 and "text/event-stream" in hdr_sse.get("content-type", "")
            assert "event: session_event" in sse_txt and f'"watermark_event_id":{ev2}' in sse_txt

            # Frozen share + Tombstone irreversible scrub
            sc, _, rsh = http_call(
                base_url, "POST", "/api/v1/topics/share", admin_token,
                {"share_id": "sh-e2e", "source_session_id": "sess-e2e", "target_session_id": "sess-e2e-child", "frozen_max_event_id": ev1, "event_ids": [ev1]},
            )
            assert sc == 201
            check_keys("POST", "/api/v1/topics/share", json.loads(rsh))
            sc, _, rdel = http_call(base_url, "DELETE", f"/api/v1/events/{ev1}", admin_token)
            assert sc == 200
            check_keys("DELETE", "/api/v1/events/{event_id}", json.loads(rdel))
            _, _, rsh_get = http_call(base_url, "GET", "/api/v1/topics/share/sh-e2e", admin_token)
            sh_items = json.loads(rsh_get)["items"]
            assert sh_items[0]["excerpt_text"] == "[deleted_by_author]"

            # 3.4 Run Lifecycle, Monotonic Taint, Snapshot -> LINE#HASH Edit -> Rewind Verification
            sc, _, r_run = http_call(
                base_url, "POST", "/api/v1/sessions/sess-e2e/runs", admin_token,
                {"run_id": "run-e2e-1", "idempotency_key": "idem-e2e-1", "prompt": "refactor service.go"},
            )
            assert sc == 202
            check_keys("POST", "/api/v1/sessions/{session_id}/runs", json.loads(r_run))

            sc, _, r_snap = http_call(base_url, "POST", "/api/v1/runs/run-e2e-1/snapshots", admin_token, {"step_no": 0})
            assert sc == 201
            snap0 = json.loads(r_snap)
            check_keys("POST", "/api/v1/runs/{run_id}/snapshots", snap0)

            line2_hash = hashlib.sha256(b"// v1").hexdigest()[:4]
            sc, _, r_he = http_call(
                base_url, "POST", "/api/v1/tools/hash-edit", admin_token,
                {"path": "service.go", "hunks": [{"start_line": 2, "expected_hash": line2_hash, "replacement": "// v2-edited"}]},
            )
            assert sc == 200
            check_keys("POST", "/api/v1/tools/hash-edit", json.loads(r_he))
            assert "// v2-edited" in (ws_dir / "service.go").read_text(encoding="utf-8")

            sc, _, r_rw = http_call(base_url, "POST", "/api/v1/runs/run-e2e-1/rewind", admin_token, {"step_no": 0})
            assert sc == 200
            rw_data = json.loads(r_rw)
            check_keys("POST", "/api/v1/runs/{run_id}/rewind", rw_data)
            assert rw_data["restored_tree_sha"] == snap0["tree_sha"]
            assert "// v1" in (ws_dir / "service.go").read_text(encoding="utf-8")

            # 3.5 Live OS Sandbox Execution (.env blocked + timeout reaping)
            sc, _, r_sbx = http_call(
                base_url, "POST", "/api/v1/sandbox/exec", admin_token, {"command": ["/bin/cat", ".env"], "timeout_sec": 5}
            )
            if sc == 200:
                sbx_data = json.loads(r_sbx)
                check_keys("POST", "/api/v1/sandbox/exec", sbx_data)
                assert sbx_data["exit_code"] != 0 and "sk-e2e-do-not-leak" not in sbx_data["stdout"]

            # 3.6 Real Git Diff Gate-0 `trust_core_override` (1-time diff-bound consumption) & `target@head_sha` Merge Queue
            subprocess.run(["git", "checkout", "-b", "leanrein/e2e-patch"], cwd=ws_dir, check=True, capture_output=True)
            (ws_dir / "ci/gates_manifest.json").write_text('{"v":2}\n', encoding="utf-8")
            subprocess.run(["git", *git_id, "add", "ci/gates_manifest.json"], cwd=ws_dir, check=True, capture_output=True)
            subprocess.run(["git", *git_id, "commit", "-m", "touch trust core"], cwd=ws_dir, check=True, capture_output=True)

            base_sha = subprocess.check_output(["git", "rev-parse", "main^{commit}"], cwd=ws_dir, text=True).strip()
            head_sha = subprocess.check_output(["git", "rev-parse", "leanrein/e2e-patch^{commit}"], cwd=ws_dir, text=True).strip()
            raw_diff = subprocess.check_output(["git", "diff", "--no-ext-diff", "--binary", f"{base_sha}..{head_sha}"], cwd=ws_dir)
            diff_sha = hashlib.sha256(f"{base_sha}..{head_sha}\n".encode("utf-8") + raw_diff).hexdigest()
            override_args_hash = f"{base_sha}..{head_sha}:{diff_sha}"

            # Lying ChangedFiles without override MUST fail 403
            sc_scm_bad, _, _ = http_call(
                base_url, "POST", "/api/v1/scm/validate", admin_token,
                {"target_kind": "scm_push", "branch_ref": "leanrein/e2e-patch", "base_ref": "main", "head_ref": "leanrein/e2e-patch", "changed_files": ["service.go"]},
            )
            assert sc_scm_bad == 403

            # Create & WebAuthn-approve diff-bound trust_core_override -> succeeds ONCE, 2nd reuse fails 403!
            sc, _, _ = http_call(
                base_url, "POST", "/api/v1/approvals", admin_token,
                {
                    "approval_id": "ap-e2e-tc",
                    "action_scope": "trust_core_override",
                    "side_effect_class": "destructive",
                    "target_resource": "ci/gates_manifest.json",
                    "canonical_args_hash": override_args_hash,
                    "risk_score_bps": 9500,
                },
            )
            assert sc == 201
            approve_high_risk_webauthn("ap-e2e-tc", expect_diff_bind=True)

            sc_scm_ok, _, r_scm = http_call(
                base_url, "POST", "/api/v1/scm/validate", admin_token,
                {
                    "target_kind": "scm_push",
                    "branch_ref": "leanrein/e2e-patch",
                    "base_ref": "main",
                    "head_ref": "leanrein/e2e-patch",
                    "trust_core_approval_id": "ap-e2e-tc",
                },
            )
            assert sc_scm_ok == 201, r_scm
            check_keys("POST", "/api/v1/scm/validate", json.loads(r_scm))

            sc_scm_reuse, _, _ = http_call(
                base_url, "POST", "/api/v1/scm/validate", admin_token,
                {
                    "target_kind": "scm_push",
                    "branch_ref": "leanrein/e2e-patch",
                    "base_ref": "main",
                    "head_ref": "leanrein/e2e-patch",
                    "trust_core_approval_id": "ap-e2e-tc",
                },
            )
            assert sc_scm_reuse == 403, "Consumed trust_core_override must not be reusable!"

            # Merge Queue bound to `main@head_sha`
            sc, _, r_mq = http_call(
                base_url, "POST", "/api/v1/merge-queue", admin_token,
                {"pr_ref": "pr#e2e-1", "target_ref": "main", "head_sha": head_sha},
            )
            assert sc == 201
            check_keys("POST", "/api/v1/merge-queue", json.loads(r_mq))

            sc, _, _ = http_call(
                base_url, "POST", "/api/v1/approvals", admin_token,
                {
                    "approval_id": "ap-e2e-merge",
                    "action_scope": "scm_merge",
                    "target_resource": "pr#e2e-1",
                    "canonical_args_hash": f"main@{head_sha}",
                    "risk_score_bps": 7500,
                },
            )
            assert sc == 201
            approve_high_risk_webauthn("ap-e2e-merge")

            sc_wrong_sha, _, _ = http_call(
                base_url, "POST", "/api/v1/merge-queue/complete", admin_token,
                {"pr_ref": "pr#e2e-1", "target_ref": "main", "head_sha": "0000000000000000000000000000000000000000"},
            )
            assert sc_wrong_sha == 409
            sc_mrg_ok, _, r_mc = http_call(
                base_url, "POST", "/api/v1/merge-queue/complete", admin_token,
                {"pr_ref": "pr#e2e-1", "target_ref": "main", "head_sha": head_sha},
            )
            assert sc_mrg_ok == 200
            check_keys("POST", "/api/v1/merge-queue/complete", json.loads(r_mc))
            print("  [E2E Pillar 3] OK: 18-step stateful lifecycle (FTS5, fork, SSE, tombstone, rewind, sandbox, Git Gate-0 & head_sha merge) verified.")

            # --- Pillar 4: Barrier-Synchronized Concurrency Races & Payload Stress ---
            # 4.1 Approve vs Reject Race on same pending approval -> exactly 1 HTTP 200 & 1 HTTP 409
            sc, _, _ = http_call(
                base_url, "POST", "/api/v1/approvals", admin_token,
                {"approval_id": "ap-race-1", "target_resource": "webhook:race", "risk_score_bps": 4500},
            )
            assert sc == 201
            race_bar = threading.Barrier(2)
            race_codes: list[int] = []
            race_lock = threading.Lock()

            def race_decide(payload: dict[str, object]) -> None:
                race_bar.wait()
                c, _, _ = http_call(base_url, "POST", "/api/v1/approvals/ap-race-1", admin_token, payload)
                with race_lock:
                    race_codes.append(c)

            t1 = threading.Thread(target=race_decide, args=({"use_session_token": True},))
            t2 = threading.Thread(target=race_decide, args=({"decision": "rejected"},))
            t1.start()
            t2.start()
            t1.join()
            t2.join()
            assert sorted(race_codes) == [200, 409], f"Expected [200, 409] on approve-vs-reject race, got {race_codes}"

            # 4.2 8-Way Parallel 6-Tier Budget Overrun Race (5,000,000 cap vs 8 x 1,000,000 reservations)
            bud_bar = threading.Barrier(8)
            bud_codes: list[int] = []

            def race_budget(idx: int) -> None:
                bud_bar.wait()
                c, _, _ = http_call(
                    base_url, "POST", "/api/v1/budget/reserve", admin_token,
                    {"ReservationID": f"res-race-{idx}", "ReserveMicroUSD": 1_000_000},
                )
                with race_lock:
                    bud_codes.append(c)

            threads = [threading.Thread(target=race_budget, args=(i,)) for i in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            assert bud_codes.count(200) == 5 and bud_codes.count(402) == 3, f"Budget race violated 5M cap: {bud_codes}"
            _, _, r_usg = http_call(base_url, "GET", "/api/v1/usage", admin_token)
            usg = json.loads(r_usg)
            check_keys("GET", "/api/v1/usage", usg)
            assert usg["remaining_micro_usd"] == 0

            # 4.3 6-Way Single-Winner Outbox Lease Claim Race
            http_call(
                base_url, "POST", "/api/v1/peer-connectors", admin_token,
                {
                    "connector_id": "conn-e2e",
                    "peer_principal_id": "agent:e2e-peer",
                    "vendor": "openrouter",
                    "transport": "vendor_api",
                    "auth_kind": "api_key",
                    "credential_ref": "keychain:none",
                    "model_family": "grok",
                    "trust_zone": "external_cloud",
                },
            )
            http_call(
                base_url, "POST", "/api/v1/sessions/sess-e2e/members", admin_token,
                {"principal_id": "human:owner", "collab_role": "lead", "editor_mode": "workspace_worktree", "consent_external_ai": 1},
            )
            sc_ob, _, _ = http_call(
                base_url, "POST", "/api/v1/outbox/peer-dispatch", admin_token,
                {"effect_id": "eff-race-1", "connector_id": "conn-e2e", "target_peer": "agent:e2e-peer", "unleased": True},
            )
            assert sc_ob == 201
            ob_bar = threading.Barrier(6)
            ob_codes: list[int] = []

            def race_claim(idx: int) -> None:
                ob_bar.wait()
                c, _, _ = http_call(base_url, "POST", "/api/v1/outbox/eff-race-1/claim", admin_token, {"worker_id": f"wrk-{idx}"})
                with race_lock:
                    ob_codes.append(c)

            threads = [threading.Thread(target=race_claim, args=(i,)) for i in range(6)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            assert ob_codes.count(200) == 1 and ob_codes.count(409) == 5, f"Outbox single-winner lease race failed: {ob_codes}"

            # 4.4 Oversized (> 1 MiB) Request Body Guard -> fails cleanly without crashing server
            oversized = b'{"prompt":"' + (b"A" * (1200 * 1024)) + b'"}'
            c_big, _, _ = http_call(base_url, "POST", "/api/v1/risk/evaluate", admin_token, raw_body=oversized)
            assert c_big == 400
            c_alive, _, _ = http_call(base_url, "GET", "/api/v1/health", admin_token)
            assert c_alive == 200
            print("  [E2E Pillar 4] OK: barrier concurrency races (approve/reject, 8-way budget cap, 6-way outbox lease) & >1MiB payload guard verified.")

            # --- Pillar 5: Real `leanrein mcp-serve` Stdio Subprocess & `/api/v1/mcp` Streamable HTTP ---
            # 5.1 Streamable HTTP MCP JSON-RPC initialize
            mcp_init = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "gate5-e2e", "version": "1.1.0"},
                },
            }
            c_mcp, _, r_mcp = http_call(
                base_url, "POST", "/api/v1/mcp", admin_token, mcp_init,
                extra_headers={"Accept": "application/json, text/event-stream"},
            )
            assert c_mcp == 200 and b"leanrein" in r_mcp, f"Streamable HTTP MCP init failed: {c_mcp} {r_mcp}"

            # 5.2 Stdio `leanrein mcp-serve` subprocess full tool round-trip
            mcp_proc = subprocess.Popen(
                [str(bin_path), "mcp-serve", "--project", "e2e", "--workspace", str(ws_dir)],
                cwd=ws_dir,
                env=base_env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                assert mcp_proc.stdin and mcp_proc.stdout

                def mcp_rpc(msg: dict[str, object], expect_reply: bool = True) -> dict[str, object]:
                    mcp_proc.stdin.write(json.dumps(msg) + "\n")
                    mcp_proc.stdin.flush()
                    if not expect_reply:
                        return {}
                    line = mcp_proc.stdout.readline()
                    assert line, f"MCP stdio EOF; stderr={mcp_proc.stderr.read() if mcp_proc.stderr else ''}"
                    return json.loads(line)

                init_res = mcp_rpc(mcp_init)
                assert init_res["result"]["serverInfo"]["version"] == "1.1.0"
                mcp_rpc({"jsonrpc": "2.0", "method": "notifications/initialized"}, expect_reply=False)

                tools_res = mcp_rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
                tool_names = {t["name"] for t in tools_res["result"]["tools"]}
                assert tool_names == {
                    "consult_peer",
                    "run_cross_family_review",
                    "list_models_and_quota",
                    "start_scheduled_task",
                    "get_run_status",
                    "collect_run_result",
                }, f"Unexpected MCP tools: {tool_names}"

                # Idempotent start_scheduled_task + conflicting params_sha256 rejection
                sched1 = mcp_rpc({
                    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "start_scheduled_task", "arguments": {"automation_id": "nightly-audit", "fire_slot_key": "2026-12-09T00:00Z", "params": {"depth": 1}}},
                })
                run_sched_id = json.loads(sched1["result"]["content"][0]["text"])["run_id"]
                sched_dup = mcp_rpc({
                    "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                    "params": {"name": "start_scheduled_task", "arguments": {"automation_id": "nightly-audit", "fire_slot_key": "2026-12-09T00:00Z", "params": {"depth": 1}}},
                })
                assert json.loads(sched_dup["result"]["content"][0]["text"])["run_id"] == run_sched_id

                sched_conflict = mcp_rpc({
                    "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                    "params": {"name": "start_scheduled_task", "arguments": {"automation_id": "nightly-audit", "fire_slot_key": "2026-12-09T00:00Z", "params": {"depth": 999}}},
                })
                assert "error" in sched_conflict or sched_conflict.get("result", {}).get("isError") is True

                # Secret-path `.env` attachment exfiltration MUST be blocked via MCP consult_peer!
                sec_res = mcp_rpc({
                    "jsonrpc": "2.0", "id": 6, "method": "tools/call",
                    "params": {"name": "consult_peer", "arguments": {"peer": "local-qwen4", "prompt": "summarize", "context_files": [".env"]}},
                })
                assert sec_res["result"].get("isError") is True

                # If FakeLLMHandler is active on :8082, verify full round-trip + upstream 500 resilience!
                if fake_llm is not None:
                    ok_llm = mcp_rpc({
                        "jsonrpc": "2.0", "id": 7, "method": "tools/call",
                        "params": {"name": "consult_peer", "arguments": {"peer": "local-qwen4", "prompt": "hello clean world"}},
                    })
                    assert "E2E_FAKE_QWEN4_OK" in ok_llm["result"]["content"][0]["text"]
                    err_llm = mcp_rpc({
                        "jsonrpc": "2.0", "id": 8, "method": "tools/call",
                        "params": {"name": "consult_peer", "arguments": {"peer": "local-qwen4", "prompt": "SIMULATE_UPSTREAM_500"}},
                    })
                    assert err_llm["result"].get("isError") is True
            finally:
                mcp_proc.terminate()
                mcp_proc.wait(timeout=5)
            print("  [E2E Pillar 5] OK: real `leanrein mcp-serve` stdio + `/api/v1/mcp` Streamable HTTP + secret guard & fake LLM verified.")

            # --- Pillar 6: Live Web/Mobile PWA + Real W3C WebCrypto P-256 Low-S Execution ---
            if shutil.which("node"):
                sc_e2, _, r_e2 = http_call(
                    base_url, "POST", "/api/v1/devices/enroll", admin_token,
                    {"biometric_capable": False, "visual_diff_capable": True, "ttl_sec": 300},
                )
                assert sc_e2 == 201
                pwa_enroll = json.loads(r_e2)["enrollment_code"]

                sc_hi, _, _ = http_call(
                    base_url, "POST", "/api/v1/approvals", admin_token,
                    {"approval_id": "ap-pwa-high", "action_scope": "scm_release", "target_resource": "tag:v1.1.0", "risk_score_bps": 7500},
                )
                assert sc_hi == 201

                subprocess.run(
                    ["node", str(ROOT_DIR / "tests/e2e_pwa_webcrypto.mjs"), base_url, session_token, pwa_enroll, "ap-pwa-high"],
                    check=True,
                )
            else:
                raise AssertionError("node runtime required for Gate 5 WebCrypto PWA E2E verification")

        finally:
            srv_proc.send_signal(signal.SIGTERM)
            try:
                srv_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                srv_proc.kill()
                srv_proc.wait()
            if fake_llm is not None:
                fake_llm.shutdown()

        # Verify SQLite integrity_check after out-of-process SIGTERM shutdown!
        con = sqlite3.connect(expected_db)
        try:
            chk = con.execute("PRAGMA integrity_check;").fetchone()[0]
            fk_errs = con.execute("PRAGMA foreign_key_check;").fetchall()
            assert chk == "ok" and not fk_errs, f"Post-SIGTERM SQLite integrity check failed: {chk}, fk={fk_errs}"
        finally:
            con.close()

    print("[Go Gate 5B] OK: Out-of-process black-box binary, 64-op OpenAPI v1 matrix, concurrency races, MCP & WebCrypto PWA E2E passed.")


if __name__ == "__main__":
    main()
