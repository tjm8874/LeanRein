#!/usr/bin/env bash
# ============================================================================
# Sample: Co-Located Tier B (128GB Apple Silicon) Headless Dual-Resident LLMs
# ============================================================================
# Reference setup for running local OpenAI-compatible inference engines on the
# SAME host machine as LeanRein (127.0.0.1 loopback_only / zero cloud egress):
#   - Port 8081 (Decision / Jev): llama-server (Metal) + Qwen3.5-4B-Q8_0.gguf
#   - Port 8082 (Primary Worker): omlx serve --headless + Qwen4-35B-A3B-oQ4e-mtp
# LeanRein Core itself remains 100% engine-agnostic via `openai_compat`.
# ============================================================================
set -euo pipefail
export NO_PROXY="127.0.0.1,localhost"
export no_proxy="127.0.0.1,localhost"

LEANREIN_DATA="${LEANREIN_DATA_DIR:-$HOME/.local/share/leanrein}"
LLAMA_SERVER="${LLAMA_SERVER_BIN:-$HOME/.local/bin/llama-server}"
OMLX_BIN="${OMLX_BIN:-$HOME/.local/bin/omlx}"
OMLX_PY="${OMLX_PYTHON:-$HOME/.local/opt/omlx-venv/bin/python}"

DECISION_HOST="127.0.0.1"
DECISION_PORT="${LEANREIN_DECISION_PORT:-8081}"
DECISION_MODEL="${LEANREIN_DECISION_GGUF:-$LEANREIN_DATA/models/gguf/Qwen3.5-4B-Q8_0.gguf}"
DECISION_LABEL="dev.leanrein.decision"

WORKER_HOST="127.0.0.1"
WORKER_PORT="${LEANREIN_WORKER_PORT:-8082}"
WORKER_MLX_DIR="${LEANREIN_MLX_DIR:-$LEANREIN_DATA/models/mlx}"
WORKER_MODEL_ID="${LEANREIN_WORKER_MODEL_ID:-Qwen4-35B-A3B-oQ4e-mtp}"
WORKER_LABEL="dev.leanrein.worker"

OMLX_BASE="$LEANREIN_DATA/omlx-base"
OMLX_SSD_CACHE="$LEANREIN_DATA/cache/omlx-kv"
LOG_DIR="$LEANREIN_DATA/logs"
PLIST_DIR="$LEANREIN_DATA/launchd"
GUI_DOMAIN="gui/$(id -u)"

mkdir -p "$LOG_DIR" "$PLIST_DIR" "$OMLX_BASE" "$OMLX_SSD_CACHE"

configure_omlx_headless() {
  "$OMLX_PY" - "$OMLX_BASE" "$WORKER_MODEL_ID" <<'PY'
import sys
from pathlib import Path
from omlx.model_settings import ModelSettingsManager

base_path = Path(sys.argv[1])
model_id = sys.argv[2]
mgr = ModelSettingsManager(base_path)
cur = mgr.get_settings(model_id)
cur.trust_remote_code = True
cur.mtp_enabled = True
cur.is_pinned = True
cur.is_default = True
if cur.max_context_window is None:
    cur.max_context_window = 65536
mgr.set_settings(model_id, cur)
PY
}

write_plists() {
  cat >"$PLIST_DIR/$DECISION_LABEL.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${DECISION_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${LLAMA_SERVER}</string>
    <string>--host</string>
    <string>${DECISION_HOST}</string>
    <string>--port</string>
    <string>${DECISION_PORT}</string>
    <string>--model</string>
    <string>${DECISION_MODEL}</string>
    <string>--alias</string>
    <string>decision-qwen3.5-4b-q8</string>
    <string>-ngl</string>
    <string>99</string>
    <string>--ctx-size</string>
    <string>16384</string>
    <string>--parallel</string>
    <string>2</string>
    <string>--flash-attn</string>
    <string>on</string>
    <string>--jinja</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <false/>
  <key>StandardOutPath</key>
  <string>${LOG_DIR}/decision-llama.log</string>
  <key>StandardErrorPath</key>
  <string>${LOG_DIR}/decision-llama.log</string>
</dict>
</plist>
EOF

  cat >"$PLIST_DIR/$WORKER_LABEL.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${WORKER_LABEL}</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>${HOME}/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string>
    <key>OMLX_HEADLESS</key>
    <string>1</string>
  </dict>
  <key>ProgramArguments</key>
  <array>
    <string>${OMLX_BIN}</string>
    <string>serve</string>
    <string>--headless</string>
    <string>--base-path</string>
    <string>${OMLX_BASE}</string>
    <string>--no-hf-cache</string>
    <string>--model-dir</string>
    <string>${WORKER_MLX_DIR}</string>
    <string>--host</string>
    <string>${WORKER_HOST}</string>
    <string>--port</string>
    <string>${WORKER_PORT}</string>
    <string>--memory-guard</string>
    <string>safe</string>
    <string>--hot-cache-max-size</string>
    <string>16GB</string>
    <string>--paged-ssd-cache-dir</string>
    <string>${OMLX_SSD_CACHE}</string>
    <string>--paged-ssd-cache-max-size</string>
    <string>50GB</string>
    <string>--max-concurrent-requests</string>
    <string>4</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <false/>
  <key>StandardOutPath</key>
  <string>${LOG_DIR}/worker-omlx.log</string>
  <key>StandardErrorPath</key>
  <string>${LOG_DIR}/worker-omlx.log</string>
</dict>
</plist>
EOF
}

wait_http_ok() {
  local name="$1"
  local url="$2"
  local timeout_sec="$3"
  local start_ts
  start_ts="$(date +%s)"
  while true; do
    if curl --noproxy '*' -fsS --max-time 2 "$url" >/dev/null 2>&1; then
      echo "  [OK] $name ready at $url"
      return 0
    fi
    if (( $(date +%s) - start_ts >= timeout_sec )); then
      echo "  [ERROR] Timed out waiting for $name ($url) after ${timeout_sec}s" >&2
      return 1
    fi
    sleep 1
  done
}

start_job() {
  local label="$1"
  local plist="$PLIST_DIR/$label.plist"
  if launchctl print "$GUI_DOMAIN/$label" >/dev/null 2>&1; then
    launchctl kickstart -k "$GUI_DOMAIN/$label" >/dev/null 2>&1 || true
  else
    launchctl bootstrap "$GUI_DOMAIN" "$plist"
  fi
}

stop_job() {
  local label="$1"
  local plist="$PLIST_DIR/$label.plist"
  if launchctl print "$GUI_DOMAIN/$label" >/dev/null 2>&1; then
    launchctl bootout "$GUI_DOMAIN/$label" >/dev/null 2>&1 || launchctl bootout "$GUI_DOMAIN" "$plist" >/dev/null 2>&1 || true
    for _ in {1..30}; do
      launchctl print "$GUI_DOMAIN/$label" >/dev/null 2>&1 || break
      sleep 0.5
    done
  fi
}

cmd_start() {
  [[ -x "$LLAMA_SERVER" ]] || { echo "ERROR: llama-server missing at $LLAMA_SERVER" >&2; exit 1; }
  [[ -f "$DECISION_MODEL" ]] || { echo "ERROR: Decision GGUF missing at $DECISION_MODEL" >&2; exit 1; }
  [[ -d "$WORKER_MLX_DIR/$WORKER_MODEL_ID" ]] || { echo "ERROR: Worker MLX missing at $WORKER_MLX_DIR/$WORKER_MODEL_ID" >&2; exit 1; }

  configure_omlx_headless
  write_plists

  echo "[Decision :$DECISION_PORT] starting $DECISION_LABEL..."
  start_job "$DECISION_LABEL"
  echo "[Worker   :$WORKER_PORT] starting $WORKER_LABEL ($WORKER_MODEL_ID, pinned + Lightning MTP)..."
  start_job "$WORKER_LABEL"

  wait_http_ok "Decision (llama-server)" "http://${DECISION_HOST}:${DECISION_PORT}/v1/models" 60
  wait_http_ok "Worker (oMLX headless)"  "http://${WORKER_HOST}:${WORKER_PORT}/v1/models" 240
}

cmd_stop() {
  stop_job "$DECISION_LABEL"
  stop_job "$WORKER_LABEL"
  echo "All LeanRein local LLM launchd jobs stopped."
}

job_pid() {
  local label="$1"
  launchctl print "$GUI_DOMAIN/$label" 2>/dev/null | awk '/pid = / {print $3; exit}' || true
}

cmd_status() {
  for entry in "Decision (:$DECISION_PORT)|$DECISION_LABEL|http://${DECISION_HOST}:${DECISION_PORT}/v1/models" \
               "Worker   (:$WORKER_PORT)|$WORKER_LABEL|http://${WORKER_HOST}:${WORKER_PORT}/v1/models"; do
    IFS='|' read -r title label url <<< "$entry"
    local pid
    pid="$(job_pid "$label")"
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      local rss
      rss="$(ps -o rss= -p "$pid" 2>/dev/null | awk '{printf "%.2f GiB", $1/1048576}')"
      if curl --noproxy '*' -fsS --max-time 2 "$url" >/dev/null 2>&1; then
        echo "$title | RUNNING (PID $pid, RSS $rss) | HTTP 200 OK"
      else
        echo "$title | WARMING UP (PID $pid, RSS $rss)"
      fi
    else
      echo "$title | STOPPED"
    fi
  done
}

cmd_smoke() {
  python3 - "$DECISION_HOST" "$DECISION_PORT" "$WORKER_HOST" "$WORKER_PORT" "$WORKER_MODEL_ID" <<'PY'
import json, math, sys, time, urllib.request

d_host, d_port, w_host, w_port, w_model = sys.argv[1:6]

_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

def post_json(url, payload, timeout=300):
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    t0 = time.perf_counter()
    with _DIRECT_OPENER.open(req, timeout=timeout) as r:
        body = json.loads(r.read())
    return body, (time.perf_counter() - t0) * 1000.0

print("=== [1/2] Jev System-1 Decision Model Smoke (top_logprobs calibration) ===")
dec_payload = {
    "model": "decision-qwen3.5-4b-q8",
    "messages": [
        {"role": "system", "content": "You are Jev, a binary routing classifier. Reply with a single token: LOCAL or CLOUD. Do not think or explain."},
        {"role": "user", "content": "Task: Format a 40-line Go struct and add JSON tags inside an isolated git worktree."}
    ],
    "max_tokens": 4,
    "temperature": 0.0,
    "seed": 42,
    "logprobs": True,
    "top_logprobs": 5,
    "chat_template_kwargs": {"enable_thinking": False},
}
res_d, dt_ms = post_json(f"http://{d_host}:{d_port}/v1/chat/completions", dec_payload)
choice_d = res_d["choices"][0]
content_d = (choice_d["message"].get("content") or "").strip()
lp_items = (choice_d.get("logprobs") or {}).get("content") or []
target_lp = next((x for x in lp_items if x.get("token", "").strip()), lp_items[0] if lp_items else {})
prob_bps = int(round(math.exp(target_lp.get("logprob", -10.0)) * 10000)) if target_lp else 0
print(f"  Decision : {content_d!r} | Confidence: {prob_bps} bps | Latency: {dt_ms:.1f} ms")
if target_lp.get("top_logprobs"):
    tops = [(x["token"], round(math.exp(x["logprob"]) * 100, 2)) for x in target_lp["top_logprobs"][:4]]
    print(f"  Top-4 (%) : {tops}")

print(f"\n=== [2/2] Primary Worker Smoke ({w_model} via headless oMLX + Lightning MTP) ===")
wrk_payload = {
    "model": w_model,
    "messages": [
        {"role": "user", "content": "Write a concise idiomatic Go function `ClampBps(v int) int` that clamps an integer to [0, 10000], plus a 3-case table-driven unit test snippet. Keep explanation to one sentence."}
    ],
    "max_tokens": 220,
    "temperature": 0.0,
    "chat_template_kwargs": {"enable_thinking": False},
}
_, warm_ms = post_json(f"http://{w_host}:{w_port}/v1/chat/completions", wrk_payload)
res_w, wt_ms = post_json(f"http://{w_host}:{w_port}/v1/chat/completions", wrk_payload)
msg_w = (res_w["choices"][0]["message"].get("content") or "").strip()
usage_w = res_w.get("usage") or {}
comp_toks = usage_w.get("completion_tokens") or 0
tps = (comp_toks / (wt_ms / 1000.0)) if wt_ms > 0 else 0.0
print(f"  Warmup   : {warm_ms/1000.0:.2f}s | Hot Run: {wt_ms/1000.0:.2f}s | Tokens: prompt={usage_w.get('prompt_tokens')} completion={comp_toks} (~{tps:.1f} tok/s)")
print("  Output   :\n" + "\n".join("    " + l for l in msg_w.splitlines()[:18]))
PY
}

case "${1:-status}" in
  start)   cmd_start ;;
  stop)    cmd_stop ;;
  restart) cmd_stop; cmd_start ;;
  status)  cmd_status ;;
  smoke)   cmd_smoke ;;
  *)
    echo "Usage: $0 {start|stop|restart|status|smoke}" >&2
    exit 2
    ;;
esac
