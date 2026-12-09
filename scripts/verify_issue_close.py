#!/usr/bin/env python3
"""Issue-Bound Verification Gate (Red-on-Base -> Green-on-HEAD -> Receipt).

Reads `ci/issue_contracts/issue_<N>.json` and verifies:
  1. Repro test exists and PASSES on HEAD (`go test <pkg> -run ^<test>$`).
  2. When `--check-red-on-base` is passed, checks out `base_commit` in an isolated
     `git worktree`, injects ONLY the repro test file, and proves the test FAILS
     on the unpatched base commit (eliminating vacuous tests).
  3. Verifies required production callsites exist in non-test Go code.
  4. Prints a structured verification receipt suitable for `gh issue close --comment`.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
CONTRACTS_DIR = ROOT / "ci/issue_contracts"


def verify_contract(path: pathlib.Path, check_red: bool) -> dict:
    c = json.loads(path.read_text(encoding="utf-8"))
    issue = c["issue"]
    pkg = c["test_pkg"]
    test_name = c["repro_test"]
    test_file = c.get("test_file", "")
    base_commit = c.get("base_commit", "")

    # 1. Verify required production callsites
    for cs in c.get("required_production_callsites", []):
        target_file = ROOT / cs["file"]
        assert target_file.is_file(), f"Issue #{issue}: missing production file {cs['file']}"
        txt = target_file.read_text(encoding="utf-8")
        assert re.search(cs["pattern"], txt), (
            f"Issue #{issue}: production file {cs['file']} missing required callsite pattern {cs['pattern']!r}"
        )

    # 2. Verify PASS on HEAD
    r_head = subprocess.run(
        ["go", "test", "-count=1", "-v", pkg, "-run", f"^{test_name}$"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    if r_head.returncode != 0 or f"--- PASS: {test_name}" not in r_head.stdout:
        raise RuntimeError(
            f"Issue #{issue} FAILED on HEAD ({pkg} -run ^{test_name}$):\n{r_head.stdout}\n{r_head.stderr}"
        )

    # 3. Optional Red-on-Base verification using isolated git worktree
    red_verified = "skipped"
    if check_red and base_commit and test_file:
        with tempfile.TemporaryDirectory(prefix=f"leanrein_red_{issue}_") as td:
            wt = pathlib.Path(td) / "wt"
            subprocess.run(["git", "worktree", "add", "--detach", str(wt), base_commit], cwd=str(ROOT), check=True, capture_output=True)
            try:
                dst = wt / test_file
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / test_file, dst)
                r_base = subprocess.run(
                    ["go", "test", "-count=1", pkg, "-run", f"^{test_name}$"],
                    cwd=str(wt),
                    capture_output=True,
                    text=True,
                )
                if r_base.returncode == 0:
                    raise RuntimeError(
                        f"Issue #{issue} VACUOUS TEST: {test_name} unexpectedly PASSED on unpatched base {base_commit}!"
                    )
                red_verified = f"FAILED_AS_EXPECTED_ON_{base_commit[:7]}"
            finally:
                subprocess.run(["git", "worktree", "remove", "--force", str(wt)], cwd=str(ROOT), capture_output=True)

    return {
        "issue": issue,
        "repro_test": test_name,
        "test_pkg": pkg,
        "head_status": "PASS",
        "base_red_check": red_verified,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("issues", nargs="*", type=int, help="Specific issue numbers (default: all contracts)")
    ap.add_argument("--check-red-on-base", action="store_true", help="Prove each repro test fails on base_commit")
    args = ap.parse_args()

    if args.issues:
        paths = [CONTRACTS_DIR / f"issue_{n}.json" for n in args.issues]
    else:
        paths = sorted(CONTRACTS_DIR.glob("issue_*.json"))

    if not paths:
        print("[Issue Gate] No issue contracts found under ci/issue_contracts/.")
        return 0

    results = []
    for p in paths:
        res = verify_contract(p, args.check_red_on_base)
        results.append(res)
        print(f"[Issue Gate] OK #{res['issue']}: {res['repro_test']} HEAD={res['head_status']} BASE={res['base_red_check']}")
    print(f"[Issue Gate] All {len(results)} issue verification contracts passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
