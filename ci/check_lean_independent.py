#!/usr/bin/env python3
"""Gate 1 Independent Lean 4 Kernel Replay (`leanchecker`, #119).

Replays all compiled `.olean` environment certificates for `LeanRein` through
the independent Lean 4 kernel checker (`lake env leanchecker LeanRein`).
Fails closed if `leanchecker` is unavailable or rejects any declaration.
"""
from __future__ import annotations

import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SPEC_DIR = ROOT / "spec"


def main() -> int:
    res = subprocess.run(
        ["lake", "env", "leanchecker", "LeanRein.VerifyRoot"],
        cwd=str(SPEC_DIR),
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        print("[Gate 1 Independent Kernel] FAIL: `lake env leanchecker LeanRein.VerifyRoot` failed!", file=sys.stderr)
        if res.stdout.strip():
            print(res.stdout, file=sys.stderr)
        if res.stderr.strip():
            print(res.stderr, file=sys.stderr)
        return 1
    print("[Gate 1 Independent Kernel] OK: `lake env leanchecker LeanRein.VerifyRoot` replayed all .olean certificates with 0 errors.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
