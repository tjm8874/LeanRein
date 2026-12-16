#!/usr/bin/env python3
"""Gate 1 Formal Kernel Audit, Axiom Hygiene, Proposition Lock & Verification Receipt (#50, #51, #52).

1. Lexical scan: forbids `sorry`, `admit`, `axiom`, `native_decide`, `implemented_by`, `extern`, `unsafe`
   across all `spec/**/*.lean` files (ignoring comments & strings).
2. Full LeanRein.* environment audit:
   - Rejects ANY `implemented_by`, `extern`, or `unsafe` constant in `LeanRein.*`.
   - Audits EVERY theorem in `LeanRein.*` (not only the catalog!) allowing strictly
     `{propext, Quot.sound, Classical.choice}` (zero `Lean.ofReduceBool` / `Lean.trustCompiler`).
3. Proposition lock & receipt (#52):
   - Locks both the proposition and its transitive project definitions (#217).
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
POLICY_MANIFEST_PATH = ROOT / "ci/policy_manifest.json"
POLICY_DIR = ROOT / "internal/policy"

SKIP_KERNEL_RE = re.compile(r"\bset_option\s+(?:«?debug»?\.)?«?(?:skipKernelTC|skipKernelTypeCheck)\b")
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


def check_go2lean_policy_gate() -> dict:
    """Gate 1G L1+L2: verify internal/policy has no forbidden directives, 1:1 manifest coverage,
    0-byte go2lean gen drift against spec/LeanRein/Gen/Policy.lean, and 0 run-diff mismatches."""
    import shutil, tempfile

    manifest = json.loads(POLICY_MANIFEST_PATH.read_text(encoding="utf-8"))
    forbidden = manifest.get("forbidden_directives", ["//lean:trusted", "//lean:may_panic"])
    exported_re = re.compile(r"^func\s+([A-Z][A-Za-z0-9_]*)\s*\(", re.MULTILINE)
    go_funcs: set[str] = set()
    for p in sorted(POLICY_DIR.glob("*.go")):
        if p.name.endswith("_test.go"):
            continue
        txt = p.read_text(encoding="utf-8")
        for bad in forbidden:
            assert bad not in txt, f"GATE1G VIOLATION: {p.relative_to(ROOT)} contains forbidden directive `{bad}`"
        for m in exported_re.finditer(txt):
            go_funcs.add(m.group(1))
    manifest_funcs = {f["go_func"]: f["bridge_theorem"] for f in manifest["functions"]}
    missing = sorted(go_funcs - set(manifest_funcs.keys()))
    extra = sorted(set(manifest_funcs.keys()) - go_funcs)
    assert not missing, f"GATE1G VIOLATION: internal/policy exported funcs missing from ci/policy_manifest.json: {missing}"
    assert not extra, f"GATE1G VIOLATION: ci/policy_manifest.json lists unknown funcs: {extra}"

    gen_path = ROOT / manifest["generated_lean"]
    committed_gen = gen_path.read_text(encoding="utf-8")
    g2l_bin = shutil.which("go2lean")
    assert g2l_bin, "GATE1G VIOLATION: go2lean binary not found on PATH"

    # Zero-byte drift check: regenerate into a temporary spec copy and diff byte-for-byte
    with tempfile.TemporaryDirectory(prefix="leanrein_g2l_") as td:
        tmp_spec = pathlib.Path(td) / "spec"
        tmp_spec.mkdir()
        shutil.copy2(SPEC_DIR / "lakefile.toml", tmp_spec / "lakefile.toml")
        shutil.copy2(SPEC_DIR / "lean-toolchain", tmp_spec / "lean-toolchain")
        (tmp_spec / "LeanRein.lean").write_text("", encoding="utf-8")
        r = subprocess.run(
            [g2l_bin, "gen", "-lean", str(tmp_spec), "-root", "LeanRein", "./internal/policy"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        assert r.returncode == 0, f"GATE1G go2lean gen failed:\n{r.stdout}\n{r.stderr}"
        regen = (tmp_spec / "LeanRein/Gen/Policy.lean").read_text(encoding="utf-8")
        assert regen == committed_gen, (
            "GATE1G DRIFT: spec/LeanRein/Gen/Policy.lean differs from `go2lean gen ./internal/policy`! "
            "Never hand-edit Gen/; regenerate with go2lean gen."
        )

    # Translator fidelity check: go2lean run-diff (real Go binary vs Lean Gen model)
    rd = subprocess.run(
        [g2l_bin, "run-diff", "-lean", "spec", "-cases", "40", "./internal/policy"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    assert rd.returncode == 0 and "0 with different results" in rd.stdout, (
        f"GATE1G go2lean run-diff failed:\n{rd.stdout}\n{rd.stderr}"
    )
    print(f"[Gate 1G] OK: {len(go_funcs)} internal/policy funcs 0-byte gen-locked, 0 forbidden directives, {rd.stdout.strip()}")
    return manifest


def main() -> int:
    update_locks = "--update-locks" in sys.argv[1:]
    policy_manifest = check_go2lean_policy_gate()
    lean_files = [p for p in sorted(SPEC_DIR.rglob("*.lean")) if ".lake" not in p.parts]
    if not lean_files:
        print("ERROR: no .lean files found under spec/", file=sys.stderr)
        return 1

    violations: list[str] = []
    for path in lean_files:
        cleaned = strip_lean_comments_and_strings(path.read_text(encoding="utf-8"))
        for match in SKIP_KERNEL_RE.finditer(cleaned):
            violations.append(f"{path.relative_to(ROOT)}: forbidden kernel option {match.group()}")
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
        + (ROOT / "ci/definition_closure.lean").read_text(encoding="utf-8")
        + "\nopen Lean in\n"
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
        "  let mut targets := #[]\n"
        "  for ref in LeanRein.verifiedTheoremCatalog do\n"
        "    let nm := parseName ref.declName\n"
        "    let some info := env.find? nm | throwError s!\"missing theorem '{ref.declName}'\"\n"
        "    let some idx := env.getModuleIdxFor? nm | throwError m!\"missing module for {nm}\"\n"
        "    targets := targets.push (ref.declName, env.header.moduleNames[idx.toNat]!)\n"
        "    let tyFmt ← Meta.ppExpr info.type\n"
        "    let tyOne := tyFmt.pretty.replace \"\\n\" \" \"\n"
        "    IO.println s!\"THM_LOCK|{ref.declName}|{tyOne}\"\n"
        "  lockGraph (env.header.moduleNames.filter (fun n => n.getRoot == `LeanRein)) targets\n"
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

    locks: dict[str, dict[str, str]] = {}
    rows: dict[str, dict] = {}
    total_thms = 0
    for line in res.stdout.splitlines():
        if line.startswith("THM_LOCK|"):
            _, decl, ty = line.split("|", 2)
            norm_ty = " ".join(ty.split())
            if decl in locks:
                raise ValueError(f"Duplicate theorem in catalog: {decl}")
            locks[decl] = {"statement_sha256": hashlib.sha256(norm_ty.encode("utf-8")).hexdigest()}
        elif line.startswith("LOCK_ROW "):
            key, name, typ, body = json.loads(line[9:])
            if key not in locks or name in rows.setdefault(key, {}):
                raise ValueError(f"Invalid closure row for {key}: {name}")
            rows[key][name] = [typ, body]
        elif line.startswith("TOTAL_THMS|"):
            total_thms = int(line.split("|", 1)[1])

    for decl, entry in locks.items():
        if decl not in rows.get(decl, {}):
            raise ValueError(f"Missing definition closure for {decl}")
        payload = json.dumps(rows[decl], sort_keys=True, separators=(",", ":"))
        entry["closure_sha256"] = hashlib.sha256(payload.encode()).hexdigest()

    for f_entry in policy_manifest["functions"]:
        bthm = f_entry["bridge_theorem"]
        assert bthm in locks, f"GATE1G (#104, #126): policy_manifest bridge_theorem {bthm} is not locked in ci/theorem_locks.json!"

    if update_locks:
        LOCKS_PATH.write_text(json.dumps(locks, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    else:
        expected = json.loads(LOCKS_PATH.read_text(encoding="utf-8"))
        if locks != expected:
            print("GATE1 PROPOSITION LOCK DRIFT: ci/theorem_locks.json does not match theorem types or definition closures!", file=sys.stderr)
            print("Run `python3 ci/check_lean_axioms.py --update-locks` after owner review.", file=sys.stderr)
            return 1

    gates_manifest = json.loads((ROOT / "ci/gates_manifest.json").read_text(encoding="utf-8"))
    g3_schema = gates_manifest["gates"]["gate3_differential_and_sqlite_kernel"]
    schema_tables = g3_schema["expected_regular_tables"]
    schema_triggers = g3_schema["expected_triggers"]

    receipt = {
        "schema_version": "1.19.0",
        "kernel_verdict": "PROVEN",
        "allowed_axioms": ["propext", "Quot.sound", "Classical.choice"],
        "forbidden_attributes": ["implemented_by", "extern", "unsafe", "native_decide", "opaque", "partial"],
        "lean_files_scanned": len(lean_files),
        "total_leanrein_theorems_audited": total_thms,
        "cataloged_theorems_proven": len(locks),
        "go2lean_policy_functions_bridged": len(policy_manifest["functions"]),
        "go2lean_rev": policy_manifest["go2lean_rev"],
        "tcb_components": [
            "Lean 4 Kernel (spec/lean-toolchain)",
            "Lean 4 independent kernel replayer (lake env leanchecker LeanRein, ci/check_lean_independent.py)",
            f"kitproj/go2lean {policy_manifest['go2lean_version']} ({policy_manifest['go2lean_rev']})",
            "Go2Lean Lean runtime allowlist (" + ", ".join(policy_manifest["tcb_allowlist"]) + ")",
            "ci/check_lean_axioms.py",
            "ci/check_lean_spec_faithfulness.py",
            "ci/measure_lean_coverage.py",
            "ci/check_guard_mutation.py",
            f"db/schema.sql ({schema_tables} tables / {schema_triggers} triggers)",
        ],
    }
    receipt_txt = json.dumps(receipt, indent=2, sort_keys=True) + "\n"
    if update_locks:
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
        f"{len(locks)} statement/closure locks & verification_receipt.json verified zero-drift)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
