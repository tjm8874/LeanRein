#!/usr/bin/env python3
"""Gate 1 Formal Kernel Audit, Axiom Hygiene, Proposition Lock & Verification Receipt (#50, #51, #52).

1. Lexical scan: forbids `sorry`, `admit`, `axiom`, `native_decide`, `implemented_by`, `extern`, `unsafe`
   across all `spec/**/*.lean` files (ignoring comments & strings).
2. Full LeanRein.* environment audit:
   - Rejects ANY `implemented_by`, `extern`, or `unsafe` constant in `LeanRein.*`.
   - Audits EVERY theorem in `LeanRein.*` (not only the catalog!) allowing strictly
     `{propext, Quot.sound, Classical.choice}` (zero `Lean.ofReduceBool` / `Lean.trustCompiler`).
3. Proposition lock & receipt (#52):
   - Computes SHA-256 of each cataloged theorem's kernel type expression.
   - Verifies against `ci/theorem_locks.json` (or writes it when `--update-locks` is passed).
   - Emits `ci/verification_receipt.json` (proven theorems, allowed axioms, TCB list, kernel_verdict).
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SPEC_DIR = ROOT / "spec"
LOCKS_PATH = ROOT / "ci/theorem_locks.json"
RECEIPT_PATH = ROOT / "ci/verification_receipt.json"

FORBIDDEN_DECL_RE = re.compile(r"\b(sorry|admit|axiom|native_decide|implemented_by|extern|unsafe|opaque|partial)\b")


def strip_lean_comments_and_strings(src: str) -> str:
    out: list[str] = []
    i, n = 0, len(src)
    block_depth = 0
    in_line = False
    in_str = False
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if in_line:
            if ch == "\n":
                in_line = False
                out.append("\n")
            i += 1
        elif block_depth > 0:
            if ch == "/" and nxt == "-":
                block_depth += 1
                i += 2
            elif ch == "-" and nxt == "/":
                block_depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
        elif in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
            elif ch == '"':
                in_str = False
                i += 1
            else:
                i += 1
        elif ch == "-" and nxt == "-":
            in_line = True
            i += 2
        elif ch == "/" and nxt == "-":
            block_depth = 1
            i += 2
        elif ch == '"':
            in_str = True
            out.append('""')
            i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def main() -> int:
    update_locks = "--update-locks" in sys.argv[1:]
    lean_files = [p for p in sorted(SPEC_DIR.rglob("*.lean")) if ".lake" not in p.parts]
    if not lean_files:
        print("ERROR: no .lean files found under spec/", file=sys.stderr)
        return 1

    violations: list[str] = []
    for path in lean_files:
        cleaned = strip_lean_comments_and_strings(path.read_text(encoding="utf-8"))
        for match in FORBIDDEN_DECL_RE.finditer(cleaned):
            violations.append(f"{path.relative_to(ROOT)}: forbidden token `{match.group(1)}`")
    if violations:
        for v in violations:
            print(f"GATE1 VIOLATION: {v}", file=sys.stderr)
        return 1

    probe = (
        "import Lean\n"
        "import Lean.Util.CollectAxioms\n"
        "import LeanRein\n"
        "open Lean in\n"
        "run_meta do\n"
        "  let env ← getEnv\n"
        "  let allowed : List Name := [`propext, `Quot.sound, `Classical.choice]\n"
        "  let isLeanRein (nm : Name) : Bool := nm.getRoot == `LeanRein\n"
        "  let isCompilerAux (nm : Name) : Bool :=\n"
        "    match nm with\n"
        "    | .str _ s => s == \"ctorIdx\" || s == \"toCtorIdx\" || s == \"noConfusion\" || s == \"noConfusionType\" || s == \"_impl\"\n"
        "    | _ => false\n"
        "  let mut totalThms : Nat := 0\n"
        "  for (nm, info) in env.constants.map₁.toList do\n"
        "    if isLeanRein nm && !isCompilerAux nm then\n"
        "      if Lean.Compiler.getImplementedBy? env nm |>.isSome then\n"
        "        throwError s!\"forbidden @[implemented_by] on '{nm}'\"\n"
        "      if Lean.isExtern env nm then\n"
        "        throwError s!\"forbidden @[extern] on '{nm}'\"\n"
        "      if info.isUnsafe then\n"
        "        throwError s!\"forbidden unsafe declaration '{nm}'\"\n"
        "      match info with\n"
        "      | .opaqueInfo _ =>\n"
        "        throwError s!\"forbidden opaque/partial declaration '{nm}'\"\n"
        "      | .thmInfo _ =>\n"
        "        totalThms := totalThms + 1\n"
        "        let axs ← Lean.collectAxioms nm\n"
        "        for ax in axs do\n"
        "          if !allowed.contains ax then\n"
        "            throwError s!\"unapproved axiom '{ax}' in theorem '{nm}'\"\n"
        "      | _ => pure ()\n"
        "  let parseName (s : String) : Name :=\n"
        "    (s.splitOn \".\").foldl (fun acc p => Name.str acc p) Name.anonymous\n"
        "  for ref in LeanRein.verifiedTheoremCatalog do\n"
        "    let nm := parseName ref.declName\n"
        "    let some info := env.find? nm | throwError s!\"missing theorem '{ref.declName}'\"\n"
        "    let tyFmt ← Meta.ppExpr info.type\n"
        "    let tyOne := tyFmt.pretty.replace \"\\n\" \" \"\n"
        "    IO.println s!\"THM_LOCK|{ref.declName}|{tyOne}\"\n"
        "  IO.println s!\"TOTAL_THMS|{totalThms}\"\n"
    )
    res = subprocess.run(
        ["lake", "env", "lean", "--stdin"],
        input=probe,
        text=True,
        cwd=str(SPEC_DIR),
        capture_output=True,
    )
    if res.returncode != 0:
        print("GATE1 KERNEL AUDIT FAILED:", file=sys.stderr)
        print(res.stdout, file=sys.stderr)
        print(res.stderr, file=sys.stderr)
        return 1

    locks: dict[str, str] = {}
    total_thms = 0
    for line in res.stdout.splitlines():
        if line.startswith("THM_LOCK|"):
            _, decl, ty = line.split("|", 2)
            norm_ty = " ".join(ty.split())
            locks[decl] = hashlib.sha256(norm_ty.encode("utf-8")).hexdigest()
        elif line.startswith("TOTAL_THMS|"):
            total_thms = int(line.split("|", 1)[1])

    if update_locks or not LOCKS_PATH.exists():
        LOCKS_PATH.write_text(json.dumps(locks, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    else:
        expected = json.loads(LOCKS_PATH.read_text(encoding="utf-8"))
        if locks != expected:
            print("GATE1 PROPOSITION LOCK DRIFT: ci/theorem_locks.json does not match kernel theorem types!", file=sys.stderr)
            print("Run `python3 ci/check_lean_axioms.py --update-locks` after owner review.", file=sys.stderr)
            return 1

    receipt = {
        "schema_version": "1.4.2",
        "kernel_verdict": "PROVEN",
        "allowed_axioms": ["propext", "Quot.sound", "Classical.choice"],
        "forbidden_attributes": ["implemented_by", "extern", "unsafe", "native_decide", "opaque", "partial"],
        "lean_files_scanned": len(lean_files),
        "total_leanrein_theorems_audited": total_thms,
        "cataloged_theorems_proven": len(locks),
        "tcb_components": [
            "Lean 4 Kernel (spec/lean-toolchain)",
            "ci/check_lean_axioms.py",
            "ci/check_guard_mutation.py",
            "db/schema.sql (52 tables / 50 triggers)",
        ],
    }
    receipt_txt = json.dumps(receipt, indent=2, sort_keys=True) + "\n"
    if update_locks or not RECEIPT_PATH.exists():
        RECEIPT_PATH.write_text(receipt_txt, encoding="utf-8")
    else:
        existing_receipt = RECEIPT_PATH.read_text(encoding="utf-8")
        if existing_receipt != receipt_txt:
            print("GATE1 RECEIPT DRIFT: ci/verification_receipt.json does not match kernel audit!", file=sys.stderr)
            print("Run `python3 ci/check_lean_axioms.py --update-locks` after owner review.", file=sys.stderr)
            return 1
    print(
        f"[Gate 1] OK: {len(lean_files)} Lean files, {total_thms} LeanRein.* theorems audited "
        f"(0 sorry/implemented_by/extern/unsafe/opaque/partial/native_decide, strict 3 axioms, "
        f"{len(locks)} proposition locks & verification_receipt.json verified zero-drift)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
