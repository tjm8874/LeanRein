#!/usr/bin/env bash
# LeanRein Zero-Leak Credential Manager (macOS Keychain primary + chmod 600 fallback)
# Never echoes, logs, or accepts secret values on argv.
set -euo pipefail

SERVICE_NAME="leanrein"
CRED_DIR="${LEANREIN_DATA_DIR:-$HOME/.local/share/leanrein}"
CRED_FILE="$CRED_DIR/credentials.env"

resolve_account() {
  case "${1:-}" in
    openrouter) echo "openrouter_api_key:OPENROUTER_API_KEY" ;;
    openai)     echo "openai_api_key:OPENAI_API_KEY" ;;
    anthropic)  echo "anthropic_api_key:ANTHROPIC_API_KEY" ;;
    gemini)     echo "gemini_api_key:GEMINI_API_KEY" ;;
    grok|xai)   echo "xai_api_key:XAI_API_KEY" ;;
    *)
      echo "ERROR: unsupported provider '${1:-}' (expected: openrouter|openai|anthropic|gemini|grok)" >&2
      exit 2
      ;;
  esac
}

get_secret_value() {
  local acct="$1"
  local env_var="$2"
  if command -v security >/dev/null 2>&1; then
    if security find-generic-password -s "$SERVICE_NAME" -a "$acct" -w 2>/dev/null; then
      return 0
    fi
  fi
  for f in "$CRED_FILE" "$HOME/.env"; do
    if [[ -f "$f" ]] && grep -sq "^${env_var}=" "$f"; then
      awk -F= -v k="$env_var" '$1 == k {sub(/^[^=]*=/, ""); print; exit}' "$f"
      return 0
    fi
  done
  return 1
}

cmd_set() {
  local provider="${1:-openrouter}"
  local pair acct env_var secret_val
  pair="$(resolve_account "$provider")"
  acct="${pair%%:*}"
  env_var="${pair#*:}"

  printf "Enter %s for LeanRein (typing hidden): " "$env_var"
  IFS= read -r -s secret_val
  echo
  if [[ -z "$secret_val" ]]; then
    echo "ERROR: empty value aborted." >&2
    exit 1
  fi

  if command -v security >/dev/null 2>&1; then
    security add-generic-password -U -s "$SERVICE_NAME" -a "$acct" -w "$secret_val" >/dev/null
    echo "[OK] Stored $env_var in macOS Keychain (service='$SERVICE_NAME', account='$acct'). Zero plaintext files written."
  else
    mkdir -p "$CRED_DIR"
    chmod 700 "$CRED_DIR"
    touch "$CRED_FILE"
    chmod 600 "$CRED_FILE"
    grep -v "^${env_var}=" "$CRED_FILE" >"${CRED_FILE}.tmp" || true
    printf "%s=%s\n" "$env_var" "$secret_val" >>"${CRED_FILE}.tmp"
    chmod 600 "${CRED_FILE}.tmp"
    mv "${CRED_FILE}.tmp" "$CRED_FILE"
    echo "[OK] Stored $env_var in $CRED_FILE (chmod 600)."
  fi
  unset secret_val
}

cmd_has() {
  local provider="${1:-openrouter}"
  local pair acct env_var
  pair="$(resolve_account "$provider")"
  acct="${pair%%:*}"
  env_var="${pair#*:}"
  if get_secret_value "$acct" "$env_var" >/dev/null 2>&1; then
    echo "[OK] Credential $env_var is configured."
    return 0
  else
    echo "[MISSING] Credential $env_var is not configured." >&2
    return 1
  fi
}

cmd_verify_openrouter() {
  local pair acct env_var key_val
  pair="$(resolve_account "openrouter")"
  acct="${pair%%:*}"
  env_var="${pair#*:}"
  if ! key_val="$(get_secret_value "$acct" "$env_var")"; then
    echo "[MISSING] OPENROUTER_API_KEY not found in macOS Keychain or ~/.env." >&2
    exit 1
  fi

  LEANREIN_PROBE_KEY="$key_val" python3 - <<'PY'
import json, os, urllib.request

key = os.environ.pop("LEANREIN_PROBE_KEY")
req = urllib.request.Request(
    "https://openrouter.ai/api/v1/key",
    headers={"Authorization": f"Bearer {key}", "User-Agent": "LeanRein/0.9.5"},
)
with urllib.request.urlopen(req, timeout=15) as r:
    data = (json.loads(r.read()) or {}).get("data") or {}

label = data.get("label") or "(unnamed)"
limit = data.get("limit")
rem = data.get("limit_remaining")
usage = data.get("usage")
free_tier = data.get("is_free_tier")
print(
    f"[OpenRouter OK] key_label={label!r} | usage=${usage if usage is not None else 0:.4f} | "
    f"limit={'$' + format(limit, '.2f') if limit is not None else 'unlimited'} | "
    f"remaining={'$' + format(rem, '.2f') if rem is not None else 'unlimited'} | free_tier={free_tier}"
)
PY
  unset key_val
}

cmd_delete() {
  local provider="${1:-openrouter}"
  local pair acct
  pair="$(resolve_account "$provider")"
  acct="${pair%%:*}"
  if command -v security >/dev/null 2>&1; then
    security delete-generic-password -s "$SERVICE_NAME" -a "$acct" >/dev/null 2>&1 || true
    echo "[OK] Removed '$acct' from macOS Keychain."
  fi
}

case "${1:-}" in
  set)    cmd_set "${2:-openrouter}" ;;
  has)    cmd_has "${2:-openrouter}" ;;
  verify)
    if [[ "${2:-openrouter}" == "openrouter" ]]; then
      cmd_verify_openrouter
    else
      cmd_has "${2:-openrouter}"
    fi
    ;;
  delete) cmd_delete "${2:-openrouter}" ;;
  *)
    echo "Usage: $0 {set|has|verify|delete} [openrouter|openai|anthropic|gemini|grok]" >&2
    exit 2
    ;;
esac
