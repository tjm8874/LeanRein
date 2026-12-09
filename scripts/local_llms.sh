#!/usr/bin/env bash
# Convenience wrapper forwarding to examples/co-located-apple-silicon/local_llms.sh
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec bash "$ROOT_DIR/examples/co-located-apple-silicon/local_llms.sh" "$@"
