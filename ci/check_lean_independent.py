#!/usr/bin/env python3
"""Gate 1 Independent Lean 4 Kernel Replay (`leanchecker`, #119) & Symbol/Instance Shadowing Audit (#142).

1. Replays all compiled `.olean` environment certificates for `LeanRein.VerifyRoot` through
   the independent Lean 4 kernel checker (`lake env leanchecker LeanRein.VerifyRoot`).
2. Scans Lean specification and proof modules for `local instance` shadowing and
   verifies symbol-isolated comparator invariants (synced with lean-verified-factory v0.8.0).
Fails closed if `leanchecker` rejects any declaration or shadowing violations are found.
"""
from __future__ import annotations

import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SPEC_DIR = ROOT / "spec"

DEF_DECL_RE = re.compile(
    r"^\s*(?:@\[[^\]]*\]\s*)*(?:(?:private|protected|noncomputable|local|scoped)\s+)*(?:def|abbrev|structure|inductive|class|instance|opaque)\s+([A-Za-z0-9_.']+)"
)
LOCAL_INSTANCE_RE = re.compile(r"^\s*(?:@\[[^\]]*\]\s*)*local\s+instance\b")


def _strip_lean_comments(text: str) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    in_block = 0
    for lineno, raw in enumerate(text.splitlines(), 1):
        buf: list[str] = []
        i, n = 0, len(raw)
        while i < n:
            if in_block == 0 and raw[i : i + 2] == "--":
                break
            if raw[i : i + 2] == "/-":
                in_block += 1
                i += 2
            elif in_block > 0 and raw[i : i + 2] == "-/":
                in_block -= 1
                i += 2
            elif in_block == 0:
                buf.append(raw[i])
                i += 1
            else:
                i += 1
        out.append((lineno, "".join(buf)))
    return out


def check_local_instance_and_symbol_shadowing() -> list[str]:
    """Check all LeanRein proof/spec files for forbidden `local instance` shadowing and
    verify Bridge/Proof modules do not redefine trusted spec symbols (#142)."""
    findings: list[str] = []
    lean_files = sorted((SPEC_DIR / "LeanRein").rglob("*.lean"))
    spec_symbols: set[str] = set()
    for p in lean_files:
        rel = p.relative_to(SPEC_DIR).as_posix()
        is_proof_layer = rel.startswith(("LeanRein/Bridge/", "LeanRein/Proofs/"))
        for lineno, line in _strip_lean_comments(p.read_text(encoding="utf-8", errors="replace")):
            if LOCAL_INSTANCE_RE.match(line):
                findings.append(f"[local_instance_shadowing] {rel}:{lineno} -> {line.strip()[:120]}")
            if not is_proof_layer and not rel.startswith("LeanRein/Gen/"):
                m = DEF_DECL_RE.match(line)
                if m:
                    spec_symbols.add(m.group(1))
    for p in lean_files:
        rel = p.relative_to(SPEC_DIR).as_posix()
        if not rel.startswith(("LeanRein/Bridge/", "LeanRein/Proofs/")):
            continue
        for lineno, line in _strip_lean_comments(p.read_text(encoding="utf-8", errors="replace")):
            m = DEF_DECL_RE.match(line)
            if m and m.group(1) in spec_symbols:
                findings.append(f"[symbol_shadowing] {rel}:{lineno} redefines trusted spec symbol `{m.group(1)}`")
    return findings


def missing_replay_modules(spec: pathlib.Path) -> list[str]:
    """Require explicit imports for all library modules, excluding the CLI."""
    from check_lean_axioms import strip_lean_comments_and_strings
    root = spec / "LeanRein/VerifyRoot.lean"
    source = strip_lean_comments_and_strings(root.read_text(encoding="utf-8"))
    imports = set(re.findall(r"(?m)^[ \t]*import\s+(LeanRein[.][\w.]+)\s*$", source))
    modules = {".".join(p.relative_to(spec).with_suffix("").parts)
               for p in (spec / "LeanRein").rglob("*.lean")}
    return sorted(modules - imports - {"LeanRein.VerifyRoot", "LeanRein.OracleCli"})


def main() -> int:
    missing = missing_replay_modules(SPEC_DIR)
    if missing:
        print(f"VerifyRoot missing imports: {missing}", file=sys.stderr)
        return 1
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

    shadow_findings = check_local_instance_and_symbol_shadowing()
    if shadow_findings:
        print("[Gate 1 Independent Comparator] FAIL: symbol/local-instance shadowing detected:", file=sys.stderr)
        for f in shadow_findings:
            print(f"  - {f}", file=sys.stderr)
        return 1

    print(
        "[Gate 1 Independent Kernel] OK: `lake env leanchecker LeanRein.VerifyRoot` replayed all .olean certificates "
        "with 0 errors (0 local_instance / symbol_shadowing violations)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
