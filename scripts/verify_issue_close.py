#!/usr/bin/env python3
"""Issue-Bound Verification Gate (Red-on-Base -> Green-on-HEAD -> Receipt, #114, #125).

Reads `ci/issue_contracts/issue_<N>.json` and verifies:
  1. Declared source patterns exist. Separate AST checks validate method wiring.
  2. Repro test compiles, runs (`"Action": "run"`), and PASSES (`"Action": "pass"`) on HEAD
     via `go test -json -count=1 <pkg> -run ^<test>$`.
  3. When `--check-red-on-base` is passed, checks out `base_commit` in an isolated
     `git worktree`, injects ONLY the repro test file, runs `go test -json`, and proves
     the target test **compiled, started (`"Action": "run"`), and FAILED (`"Action": "fail"`)**
     — rejecting `[build failed]`, compile errors, skips, or unexecuted tests (#114).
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


def _parse_go_test_json(stdout: str, test_name: str) -> tuple[bool, bool, bool, bool]:
    """Parse `go test -json` output for `test_name`.
    Returns `(build_failed, ran, passed, failed)`."""
    build_failed = False
    ran = False
    passed = False
    failed = False
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            if "[build failed]" in line or "build failed" in line:
                build_failed = True
            continue
        act = ev.get("Action", "")
        if act == "build-fail":
            build_failed = True
        if ev.get("Test") == test_name:
            if act == "run":
                ran = True
            elif act == "pass":
                passed = True
            elif act == "fail":
                failed = True
    return build_failed, ran, passed, failed


def verify_contract(path: pathlib.Path, check_red: bool) -> dict:
    c = json.loads(path.read_text(encoding="utf-8"))
    issue = c["issue"]
    if path.name != f"issue_{issue}.json":
        raise RuntimeError(f"Issue contract ID mismatch: {path}")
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

    # 2. Verify real compiled execution & PASS on HEAD via `go test -json`
    r_head = subprocess.run(
        ["go", "test", "-json", "-count=1", pkg, "-run", f"^{test_name}$"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    bf_h, ran_h, pass_h, fail_h = _parse_go_test_json(r_head.stdout, test_name)
    if r_head.returncode != 0 or bf_h or not ran_h or not pass_h or fail_h:
        raise RuntimeError(
            f"Issue #{issue} FAILED on HEAD ({pkg} -run ^{test_name}$): "
            f"rc={r_head.returncode} build_failed={bf_h} ran={ran_h} pass={pass_h} fail={fail_h}\n"
            f"{r_head.stdout}\n{r_head.stderr}"
        )

    # 3. Optional Red-on-Base verification using isolated git worktree (#114: reject compile errors/skips!)
    red_verified = "skipped"
    if check_red:
        marker = c.get("expected_failure", "").strip()
        if not (base_commit and test_file and marker):
            raise RuntimeError(f"Issue #{issue}: missing base commit, test file or expected failure")
        with tempfile.TemporaryDirectory(prefix=f"leanrein_red_{issue}_") as td:
            wt = pathlib.Path(td) / "wt"
            subprocess.run(["git", "worktree", "add", "--detach", str(wt), base_commit], cwd=str(ROOT), check=True, capture_output=True)
            try:
                dst = wt / test_file
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / test_file, dst)
                r_base = subprocess.run(
                    ["go", "test", "-json", "-count=1", pkg, "-run", f"^{test_name}$"],
                    cwd=str(wt),
                    capture_output=True,
                    text=True,
                )
                bf_b, ran_b, pass_b, fail_b = _parse_go_test_json(r_base.stdout, test_name)
                if bf_b:
                    raise RuntimeError(
                        f"Issue #{issue} INVALID RED CHECK (#114): {test_name} FAILED TO COMPILE on base {base_commit} "
                        f"(compile errors are not runtime test failures!):\n{r_base.stdout}\n{r_base.stderr}"
                    )
                if not ran_b:
                    raise RuntimeError(
                        f"Issue #{issue} INVALID RED CHECK (#114): {test_name} NEVER EXECUTED on base {base_commit}:\n{r_base.stdout}\n{r_base.stderr}"
                    )
                if r_base.returncode == 0 or pass_b or not fail_b:
                    raise RuntimeError(
                        f"Issue #{issue} VACUOUS TEST (#114/#125): {test_name} did not FAIL at runtime on unpatched base {base_commit}! "
                        f"(rc={r_base.returncode} pass={pass_b} fail={fail_b})"
                    )
                output = []
                for line in r_base.stdout.splitlines():
                    event = json.loads(line)
                    name = event.get("Test", "")
                    if event.get("Action") == "output" and (name == test_name or name.startswith(test_name + "/")):
                        output.append(event.get("Output", ""))
                if marker not in "".join(output):
                    raise RuntimeError(f"Issue #{issue}: expected failure {marker!r} missing from {output!r}")
                red_verified = f"RUNTIME_FAIL_VERIFIED_ON_{base_commit[:7]}"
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
    ap.add_argument("--check-red-on-base", action="store_true", help="Prove each repro test compiles, runs, and fails on base_commit")
    args = ap.parse_args()

    if args.issues:
        paths = [CONTRACTS_DIR / f"issue_{n}.json" for n in args.issues]
    else:
        paths = sorted(CONTRACTS_DIR.glob("issue_*.json"))
        gates = json.loads((ROOT / "ci/gates_manifest.json").read_text(encoding="utf-8"))["gates"]
        required = gates["gate2g_issue_regressions"]["required_issues"]
        if sorted(json.loads(p.read_text())["issue"] for p in paths) != required:
            raise SystemExit("Issue contract inventory differs from Gate 2G manifest")

    if not paths:
        print("[Issue Gate] No issue contracts found under ci/issue_contracts/.")
        return 1

    results = []
    for p in paths:
        res = verify_contract(p, args.check_red_on_base)
        results.append(res)
        print(f"[Issue Gate] OK #{res['issue']}: {res['repro_test']} HEAD={res['head_status']} BASE={res['base_red_check']}")
    print(f"[Issue Gate] All {len(results)} issue verification contracts passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
