#!/usr/bin/env python3
"""Gate 2G / Gate 3 Critical-Domain Loop Inventory & 3-Way Lean Oracle Checker (#169).

1. Scans all Critical Domain Go files (`internal/policy/**`, `internal/store/**`,
   `internal/run/control.go`) using the real Go AST extractor from `ci/measure_lean_coverage.py`
   and asserts 1-to-1 parity with `ci/loop_inventory.json` (zero unclassified or drifted loops).
2. Verifies every bounded/progress/retry loop entry references a locked Lean 4 theorem in
   `ci/theorem_locks.json`.
3. Runs differential verification against `spec/.lake/build/bin/leanrein-oracle loop-batch`
   across bounded scans, overflow-guarded progress scans, and bounded retry traces.
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tomllib
from collections import Counter

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "ci"))
import measure_lean_coverage as mlc  # noqa: E402


def _extract_critical_loops() -> list[tuple[str, str, int]]:
    cfg = tomllib.loads((ROOT / "ci/lean_coverage.toml").read_text(encoding="utf-8"))["coverage"]
    exclude = cfg["exclude_globs"]
    crit = cfg["critical_globs"]
    gen = cfg.get("generated_globs", [])
    go_entries: list[tuple[str, pathlib.Path, bool]] = []
    for p in sorted(ROOT.rglob("*.go")):
        rel = p.relative_to(ROOT).as_posix()
        if mlc._matches_any(rel, exclude) or not mlc._matches_any(rel, crit):
            continue
        go_entries.append((rel, p, mlc._matches_any(rel, gen)))

    _, _, _, decisions, mode = mlc.parse_go_files_batch(ROOT, go_entries, use_go_ast=True, require_go_ast=True)
    assert mode == "go_ast", f"expected go_ast mode, got {mode}"
    ordinals: Counter[tuple[str, str]] = Counter()
    found: list[tuple[str, str, int]] = []
    for d in sorted((x for x in decisions if x.category == "loop"), key=lambda x: (x.file, x.line)):
        ordinals[(d.file, d.enclosing_fn)] += 1
        found.append((d.file, d.enclosing_fn, ordinals[(d.file, d.enclosing_fn)]))
    return found


def check_loop_inventory_and_locks() -> int:
    inv = json.loads((ROOT / "ci/loop_inventory.json").read_text(encoding="utf-8"))
    locks = json.loads((ROOT / "ci/theorem_locks.json").read_text(encoding="utf-8"))
    allowed_cats = set(inv["categories"].keys())

    entries = inv["loops"]
    ledger_keys = []
    for e in entries:
        assert e["category"] in allowed_cats, f"unknown loop category in {e['id']}: {e['category']}"
        if e["category"] != "c_external_cancel_poll":
            thm = e.get("theorem", "")
            assert thm in locks, f"loop {e['id']} theorem {thm!r} missing from ci/theorem_locks.json"
        ledger_keys.append((e["file"], e["enclosing_fn"], int(e["ordinal"])))

    assert len(ledger_keys) == len(set(ledger_keys)), "duplicate (file, enclosing_fn, ordinal) in ci/loop_inventory.json"
    actual_keys = _extract_critical_loops()

    missing = sorted(set(actual_keys) - set(ledger_keys))
    stale = sorted(set(ledger_keys) - set(actual_keys))
    assert not missing, f"LOOP_INVENTORY_DRIFT: unclassified critical-domain loops: {missing}"
    assert not stale, f"LOOP_INVENTORY_DRIFT: stale entries in ci/loop_inventory.json: {stale}"
    return len(actual_keys)


def check_lean_loop_oracle() -> int:
    oracle_bin = ROOT / "spec/.lake/build/bin/leanrein-oracle"
    cmd = [str(oracle_bin), "loop-batch"] if oracle_bin.is_file() else ["lake", "exe", "leanrein-oracle", "loop-batch"]

    vectors: list[tuple[str, str]] = []
    for limit in (0, 1, 5, 100):
        for avail in (0, 1, 4, 5, 6, 120):
            vectors.append((f"run-scan|{limit}|{avail}", str(min(limit, avail))))
    for limit in (0, 3, 5):
        for seq, want in [
            ("", "0,false"),
            ("0,0", f"{min(limit, 2)},false"),
            ("0,1,0", ("0,false" if limit == 0 else "2,true")),
            ("1,0,0", ("0,false" if limit == 0 else "1,true")),
            ("0,0,0,0,0,0", f"{min(limit, 6)},false"),
        ]:
            vectors.append((f"run-progress|{limit}|{seq}", want))
    for cap in (0, 1, 3, 5):
        vectors.append((f"run-retry|{cap}|", "0,completed"))
        vectors.append((f"run-retry|{cap}|0", "1,halted_non_retryable"))
        all_retry = ",".join(["1"] * (cap + 1))
        vectors.append((f"run-retry|{cap}|{all_retry}", f"{cap},max_retries_exceeded"))
        if cap >= 2:
            vectors.append((f"run-retry|{cap}|1,0,1", "2,halted_non_retryable"))

    r = subprocess.run(
        cmd,
        cwd=str(ROOT / "spec"),
        input="\n".join(v[0] for v in vectors) + "\n",
        capture_output=True,
        text=True,
        check=True,
    )
    got = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
    assert len(got) == len(vectors), f"leanrein-oracle loop-batch count mismatch: {len(got)} vs {len(vectors)}"
    for (vec, want), actual in zip(vectors, got):
        assert actual == want, f"loop oracle mismatch on {vec}: got={actual!r} want={want!r}"
    return len(vectors)


def main() -> int:
    n_loops = check_loop_inventory_and_locks()
    n_vecs = check_lean_loop_oracle()
    print(
        f"[Gate 2G/3 Loop SSOT] OK: {n_loops}/{n_loops} critical-domain loops classified & theorem-locked "
        f"(0 drift), {n_vecs}/{n_vecs} loop-batch Lean oracle vectors matched."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
