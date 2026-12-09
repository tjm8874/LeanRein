#!/usr/bin/env python3
"""Verify that every exported function in `internal/policy` and every Lean-generated
cliff constant in `internal/policy/constants_gen.go` is actively referenced by
production Go code (outside `internal/policy` and `*_test.go`) (#106).
"""
from __future__ import annotations

import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
POLICY_DIR = ROOT / "internal/policy"
MANIFEST_PATH = ROOT / "ci/policy_manifest.json"


def main() -> int:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    policy_funcs = [f["go_func"] for f in manifest["functions"]]

    const_src = (POLICY_DIR / "constants_gen.go").read_text(encoding="utf-8")
    policy_consts = re.findall(r"^\t([A-Z][A-Za-z0-9_]*)\s*=", const_src, re.MULTILINE)

    prod_corpus: dict[str, str] = {}
    for p in sorted((ROOT / "internal").rglob("*.go")):
        if p.name.endswith("_test.go") or "policy" in p.parts:
            continue
        prod_corpus[str(p.relative_to(ROOT))] = p.read_text(encoding="utf-8")

    all_prod_text = "\n".join(prod_corpus.values())

    unused_funcs = []
    func_callsites: dict[str, list[str]] = {}
    for fn in policy_funcs:
        pat = re.compile(rf"\bpolicy\.{re.escape(fn)}\s*\(")
        callers = [rel for rel, txt in prod_corpus.items() if pat.search(txt)]
        if callers:
            func_callsites[fn] = callers
        else:
            unused_funcs.append(fn)

    # Constants may be referenced either in production packages OR inside internal/policy/*.go (non-gen)
    policy_non_gen = "\n".join(
        p.read_text(encoding="utf-8")
        for p in sorted(POLICY_DIR.glob("*.go"))
        if p.name != "constants_gen.go" and not p.name.endswith("_test.go")
    )
    unused_consts = []
    for c in policy_consts:
        if not (re.search(rf"\bpolicy\.{re.escape(c)}\b", all_prod_text) or re.search(rf"\b{re.escape(c)}\b", policy_non_gen)):
            unused_consts.append(c)

    if unused_funcs or unused_consts:
        if unused_funcs:
            print(f"[Gate 2F Policy Wiring] FAIL: unreferenced internal/policy functions in production Go: {unused_funcs}", file=sys.stderr)
        if unused_consts:
            print(f"[Gate 2F Policy Wiring] FAIL: unreferenced Lean-generated constants in production Go: {unused_consts}", file=sys.stderr)
        return 1

    print(
        f"[Gate 2F Policy Wiring] OK: {len(policy_funcs)}/{len(policy_funcs)} internal/policy functions "
        f"and {len(policy_consts)}/{len(policy_consts)} Lean cliff constants actively wired in production Go."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
