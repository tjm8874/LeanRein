#!/usr/bin/env bash
# Installs LeanRein as a first-class Google Antigravity Plugin (~/.gemini/config/plugins/leanrein).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
BIN_DIR="${LEANREIN_BIN_DIR:-$HOME/.local/bin}"
DATA_DIR="${LEANREIN_DATA_DIR:-$HOME/.local/share/leanrein}"
PLUGIN_DIR="${ANTIGRAVITY_PLUGINS_DIR:-$HOME/.gemini/config/plugins}/leanrein"

mkdir -p "$BIN_DIR" "$DATA_DIR" "$PLUGIN_DIR/assets" "$PLUGIN_DIR/skills/leanrein"

if [[ ! -x "$BIN_DIR/leanrein" ]]; then
  echo "[install_plugin] Building pure-Go leanrein binary -> $BIN_DIR/leanrein"
  (cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$BIN_DIR/leanrein" ./cmd/leanrein)
fi

LEANREIN_DB_PATH="$DATA_DIR/hub.db" "$BIN_DIR/leanrein" init --project default

cp -f "$SCRIPT_DIR/plugin.json" "$PLUGIN_DIR/plugin.json"
cp -f "$SCRIPT_DIR/README.md" "$PLUGIN_DIR/README.md"
cp -f "$SCRIPT_DIR/assets/logo.svg" "$PLUGIN_DIR/assets/logo.svg"
cp -f "$SCRIPT_DIR/skills/leanrein/SKILL.md" "$PLUGIN_DIR/skills/leanrein/SKILL.md"

cat > "$PLUGIN_DIR/mcp_config.json" <<JSON
{
  "mcpServers": {
    "broker": {
      "command": "${BIN_DIR}/leanrein",
      "args": [
        "mcp-serve",
        "--project",
        "default"
      ],
      "env": {
        "LEANREIN_DB_PATH": "${DATA_DIR}/hub.db",
        "NO_PROXY": "127.0.0.1,localhost",
        "no_proxy": "127.0.0.1,localhost"
      }
    }
  }
}
JSON

echo "[install_plugin] Installed Antigravity Plugin at: $PLUGIN_DIR"
