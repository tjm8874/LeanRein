#!/usr/bin/env python3
"""Gate 2F Policy Wiring & Anti-Cliff-Literal Guard (#106, #117, #123).

1. Strips Go comments (`//`, `/* */`) and string literals before scanning production Go
   so comments/strings can never satisfy wiring checks (#123).
2. Verifies every exported function in `ci/policy_manifest.json` and every Lean-generated
   cliff/schema constant in `internal/policy/constants_gen.go` is actively referenced
   in production Go code (outside `internal/policy` and `*_test.go`).
3. Fails if any production Go file outside `internal/policy` hardcodes Lean-governed
   cliff/TTL/schema-count literals in comparison or assignment expressions (#117).
"""
from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
POLICY_DIR = ROOT / "internal/policy"
MANIFEST_PATH = ROOT / "ci/policy_manifest.json"
WIRING_RULES_PATH = ROOT / "ci/policy_wiring_rules.gen.json"


def load_lean_wiring_rules(
    wiring_rules_path: pathlib.Path = WIRING_RULES_PATH,
) -> tuple[list[tuple[re.Pattern[str], str]], list[dict]]:
    """Load Lean-generated Gate 2F cliff regexes and Go AST method wiring rules (#135).
    Zero handwritten cliff numeric literals or per-FSM wiring arrays in Python."""
    raw = json.loads(wiring_rules_path.read_text(encoding="utf-8"))
    cliffs = [
        (re.compile(item["regex"]), item["description"])
        for item in raw["forbidden_cliff_patterns"]
    ]
    ast_rules = list(raw["ast_method_wiring_rules"])
    assert cliffs, "ci/policy_wiring_rules.gen.json has empty forbidden_cliff_patterns"
    assert ast_rules, "ci/policy_wiring_rules.gen.json has empty ast_method_wiring_rules"
    return cliffs, ast_rules


def strip_go_comments_and_strings(src: str) -> str:
    """Return Go source with //, /* */ comments and raw/interpreted string literals blanked."""
    out: list[str] = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            end = src.find("\n", i)
            if end == -1:
                break
            out.append("\n")
            i = end + 1
        elif c == "/" and i + 1 < n and src[i + 1] == "*":
            end = src.find("*/", i + 2)
            if end == -1:
                break
            out.append(" " * src[i : end + 2].count("\n"))
            i = end + 2
        elif c == "`":
            end = src.find("`", i + 1)
            if end == -1:
                break
            out.append('""')
            i = end + 1
        elif c == '"':
            j = i + 1
            while j < n and src[j] != '"':
                if src[j] == "\\" and j + 1 < n:
                    j += 2
                else:
                    j += 1
            out.append('""')
            i = j + 1
        elif c == "'":
            j = i + 1
            if j < n and src[j] == "\\":
                j += 2
            else:
                j += 1
            out.append("''")
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def check_admission_mask() -> None:
    raw = (ROOT / "internal/store/admission.go").read_text().split("func (s *Store) AdmitTool(", 1)[1].split("\n}", 1)[0]
    code = strip_go_comments_and_strings(raw)
    if (not re.search(r"bits\s*:=\s*sopMask\(sopFacts\{", code)
            or "policy.MCPAdmission[bits]" not in code
            or '"sop_mask": bits' not in raw
            or len(re.findall(r"\bbits\b", code)) != 3
            or re.search(r"\bfor\b|<<|>>|[|&]=", code)):
        raise RuntimeError("AdmitTool must use one generated mask for the decision and the span")


def main() -> int:
    check_admission_mask()
    forbidden_cliff_patterns, ast_method_wiring_rules = load_lean_wiring_rules()
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    policy_funcs = [f["go_func"] for f in manifest["functions"]]

    const_src = (POLICY_DIR / "constants_gen.go").read_text(encoding="utf-8")
    policy_consts = re.findall(r"^\t([A-Z][A-Za-z0-9_]*)\s*=", const_src, re.MULTILINE)

    prod_corpus: dict[str, str] = {}
    cliff_violations: list[str] = []
    for p in sorted((ROOT / "internal").rglob("*.go")):
        if p.name.endswith("_test.go") or "policy" in p.parts:
            continue
        rel = str(p.relative_to(ROOT))
        stripped = strip_go_comments_and_strings(p.read_text(encoding="utf-8"))
        prod_corpus[rel] = stripped
        for pat, desc in forbidden_cliff_patterns:
            for m in pat.finditer(stripped):
                cliff_violations.append(f"{rel}: hardcoded {desc} -> `{m.group(0)}`")

    all_prod_text = "\n".join(prod_corpus.values())

    unused_funcs = []
    for fn in policy_funcs:
        pat = re.compile(rf"\bpolicy\.{re.escape(fn)}\s*\(")
        if not any(pat.search(txt) for txt in prod_corpus.values()):
            unused_funcs.append(fn)

    policy_non_gen = "\n".join(
        strip_go_comments_and_strings(p.read_text(encoding="utf-8"))
        for p in sorted(POLICY_DIR.glob("*.go"))
        if p.name != "constants_gen.go" and not p.name.endswith("_test.go")
    )
    unused_consts = []
    for c in policy_consts:
        if not (re.search(rf"\bpolicy\.{re.escape(c)}\b", all_prod_text) or re.search(rf"\b{re.escape(c)}\b", policy_non_gen)):
            unused_consts.append(c)

    # (#132, #131, #135) Verify per-(file, method) Go AST call sites from Lean SSOT manifest + fixture self-tests
    ast_res = subprocess.run(
        ["go", "run", str(ROOT / "scripts/check_go_ast_wiring.go"), "--self-test", "--rules-json", json.dumps(ast_method_wiring_rules)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    if ast_res.returncode != 0:
        if ast_res.stdout.strip():
            print(ast_res.stdout.strip(), file=sys.stderr)
        if ast_res.stderr.strip():
            print(ast_res.stderr.strip(), file=sys.stderr)
        cliff_violations.append("Go AST method-level wiring verification failed (see stderr above)")
    else:
        if ast_res.stdout.strip():
            print(ast_res.stdout.strip())

    if unused_funcs or unused_consts or cliff_violations:
        if unused_funcs:
            print(f"[Gate 2F Policy Wiring] FAIL: unreferenced internal/policy functions in production Go: {unused_funcs}", file=sys.stderr)
        if unused_consts:
            print(f"[Gate 2F Policy Wiring] FAIL: unreferenced Lean-generated constants in production Go: {unused_consts}", file=sys.stderr)
        if cliff_violations:
            print("[Gate 2F Policy Wiring] FAIL: hardcoded Lean cliff literals in production Go:", file=sys.stderr)
            for v in cliff_violations:
                print(f"  - {v}", file=sys.stderr)
        return 1

    print(
        f"[Gate 2F Policy Wiring] OK: {len(policy_funcs)}/{len(policy_funcs)} internal/policy functions "
        f"and {len(policy_consts)}/{len(policy_consts)} Lean cliff constants actively wired (comments/strings stripped, 0 hardcoded cliff literals)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
