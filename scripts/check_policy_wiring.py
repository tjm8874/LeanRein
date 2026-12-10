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

# Hardcoded cliff/TTL/schema/stall/quota/compaction patterns forbidden in production Go outside internal/policy (#117, #130).
FORBIDDEN_CLIFF_PATTERNS = [
    (re.compile(r"\b(?:bps|riskBps|usedBps|minConf)\s*(?:<=|>=|<|>|==|=)\s*(?:1500|2500|7500|9500)\b"), "risk/quota cliff bps literal (use policy.* constant)"),
    (re.compile(r"\bttlSec\s*(?:<=|>=|<|>|==|=)\s*(?:300|900|3600)\b"), "TTL cliff literal (use policy.MaxChallengeTTLSec/DefaultIdleTTLSec/DefaultHardTTLSec)"),
    (re.compile(r"\b(?:reg|trg)\s*==\s*(?:48|50|51|52|53)\b"), "schema table/trigger count literal (use policy.Canonical*/Legacy* constant)"),
    (re.compile(r"\b(?:stallCount|nextStall|StepsWithoutProgress)\s*(?:<=|>=|<|>|==)\s*(?:8|9)\b"), "stall cliff literal (use policy.StallWarnSteps/StallHaltSteps)"),
    (re.compile(r"\b(?:usedPct|quotaPct)\s*(?:<=|>=|<|>|==)\s*95\b"), "quota evacuate cliff literal (use policy.QuotaEvacuatePct)"),
    (re.compile(r"\bpendingCount\s*(?:<=|>=|<|>|==)\s*20\b"), "compaction pending cliff literal (use policy.MaxCompactionPending)"),
]

# Method-level Go AST wiring rules verified via `go/parser` in `scripts/check_go_ast_wiring.go` (#131, #132).
# Immune to sibling-method masking in the same file, comments, and string literals.
AST_METHOD_WIRING_RULES = [
    {"file": "internal/api/v120_routes.go", "method": "handleCancelRun", "required_call": "policy.CanTransitionRunStatus", "reason": "handleCancelRun must guard runs.status via policy.CanTransitionRunStatus"},
    {"file": "internal/api/v120_routes.go", "method": "stepRunPersistent", "required_call": "policy.CanStepRunStatus", "reason": "stepRunPersistent must guard runs.status via policy.CanStepRunStatus"},
    {"file": "internal/store/ledger.go", "method": "CompleteEffect", "required_call": "policy.CanFinalizeEffect", "reason": "CompleteEffect must guard external_effects.status via policy.CanFinalizeEffect"},
    {"file": "internal/store/ledger.go", "method": "FinalizePeerDispatchAtomic", "required_call": "policy.CanFinalizeEffect", "reason": "FinalizePeerDispatchAtomic must guard external_effects.status via policy.CanFinalizeEffect"},
    {"file": "internal/store/ledger_dispatch.go", "method": "PrepareReserveAndDispatchPeerAtomic", "required_call": "policy.CanFinalizeEffect", "reason": "PrepareReserveAndDispatchPeerAtomic must guard external_effects.status via policy.CanFinalizeEffect"},
    {"file": "internal/store/ledger_usage.go", "method": "RecoverStaleRunsAndLeases", "required_call": "policy.CanFinalizeEffect", "reason": "RecoverStaleRunsAndLeases must guard external_effects.status via policy.CanFinalizeEffect"},
    {"file": "internal/run/collab.go", "method": "ConsultPeer", "required_call": "*.PrepareReserveAndDispatchPeerAtomic", "reason": "#131 ConsultPeer must use single-Tx atomic prepare+reserve+dispatch"},
    {"file": "internal/run/collab.go", "method": "ConsultPeer", "forbidden_call": "*.Reserve6Tier", "reason": "#131 ConsultPeer must not split Reserve6Tier into a separate Tx"},
    {"file": "internal/run/collab.go", "method": "ConsultPeer", "forbidden_call": "*.MarkEffectDispatched", "reason": "#131 ConsultPeer must not split MarkEffectDispatched into a separate Tx"},
]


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


def main() -> int:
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
        for pat, desc in FORBIDDEN_CLIFF_PATTERNS:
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

    # (#132, #131) Verify per-(file, method) Go AST call sites + built-in fixture self-tests
    ast_res = subprocess.run(
        ["go", "run", str(ROOT / "scripts/check_go_ast_wiring.go"), "--self-test", "--rules-json", json.dumps(AST_METHOD_WIRING_RULES)],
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
