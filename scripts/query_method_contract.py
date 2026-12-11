#!/usr/bin/env python3
"""Read-only pre-edit reverse lookup of Go method SSOT contracts (#152).

Given a Go file and/or method name, aggregates existing SSOT artifacts without
modifying any generated files, locks, or receipts:
  - `ci/policy_wiring_rules.gen.json` (via `scripts/check_policy_wiring.load_lean_wiring_rules`)
  - `ci/policy_manifest.json` (`go_func` -> `bridge_theorem` / `obligation`)
  - `ci/theorem_locks.json` (locked proposition index)
  - `ci/issue_contracts/*.json` (reference-only issue contracts & regression tests)

Never claims that a theorem or test passed merely from name/file existence.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
from typing import Any

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
DEFAULT_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from check_policy_wiring import load_lean_wiring_rules  # noqa: E402

ISSUE_REF_RE = re.compile(r"#(\d+)\b")


def _norm_rel(path_str: str) -> str:
    return path_str.replace("\\", "/").lstrip("./")


def _load_json_optional(path: pathlib.Path, missing: list[str], label: str) -> dict[str, Any] | None:
    if not path.is_file():
        missing.append(label)
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def query_method_contract(
    repo_root: pathlib.Path,
    method: str,
    file_path: str | None = None,
) -> dict[str, Any]:
    root = repo_root.resolve()
    missing_inputs: list[str] = []
    sources: list[str] = []

    wiring_path = root / "ci/policy_wiring_rules.gen.json"
    manifest_path = root / "ci/policy_manifest.json"
    locks_path = root / "ci/theorem_locks.json"
    contracts_dir = root / "ci/issue_contracts"

    ast_rules: list[dict[str, Any]] = []
    if not wiring_path.is_file():
        missing_inputs.append("ci/policy_wiring_rules.gen.json")
    else:
        _, ast_rules = load_lean_wiring_rules(wiring_path)
        sources.append("ci/policy_wiring_rules.gen.json")

    manifest_raw = _load_json_optional(manifest_path, missing_inputs, "ci/policy_manifest.json")
    manifest_by_func: dict[str, dict[str, Any]] = {}
    if manifest_raw is not None:
        sources.append("ci/policy_manifest.json")
        for fn in manifest_raw.get("functions", []):
            gf = fn.get("go_func", "")
            if gf:
                manifest_by_func[gf] = fn

    locks_raw = _load_json_optional(locks_path, missing_inputs, "ci/theorem_locks.json")
    locked_theorems: set[str] = set()
    if locks_raw is not None:
        sources.append("ci/theorem_locks.json")
        if isinstance(locks_raw.get("locks"), dict):
            locked_theorems.update(locks_raw["locks"].keys())
        elif isinstance(locks_raw.get("theorems"), dict):
            locked_theorems.update(locks_raw["theorems"].keys())
        else:
            for k, v in locks_raw.items():
                if isinstance(v, (str, dict)) and "." in k:
                    locked_theorems.add(k)

    contracts_by_issue: dict[int, tuple[str, dict[str, Any]]] = {}
    all_contracts: list[tuple[str, dict[str, Any]]] = []
    if not contracts_dir.is_dir():
        missing_inputs.append("ci/issue_contracts")
    else:
        for cp in sorted(contracts_dir.glob("issue_*.json")):
            rel_cp = cp.relative_to(root).as_posix()
            data = json.loads(cp.read_text(encoding="utf-8"))
            all_contracts.append((rel_cp, data))
            if isinstance(data.get("issue"), int):
                contracts_by_issue[data["issue"]] = (rel_cp, data)

    norm_file = _norm_rel(file_path) if file_path else None
    matched_rules: list[dict[str, Any]] = []
    candidate_files: set[str] = set()
    for r in ast_rules:
        if r.get("method") != method:
            continue
        r_file = _norm_rel(r.get("file", ""))
        candidate_files.add(r_file)
        if norm_file is None or r_file == norm_file:
            matched_rules.append(r)

    ambiguous_candidates: list[dict[str, str]] = []
    if norm_file is None and len(candidate_files) > 1:
        ambiguous_candidates = [
            {"file": f, "method": method} for f in sorted(candidate_files)
        ]

    # (#154) When --file is omitted and the method resolves to a unique file, reuse that
    # resolved file path when matching issue contract callsites so results match --file.
    effective_file = norm_file
    if effective_file is None and len(candidate_files) == 1:
        effective_file = next(iter(candidate_files))

    unresolved: list[dict[str, str]] = []
    if not matched_rules:
        unresolved.append({
            "kind": "no_matching_rules",
            "detail": (
                f"No AST wiring rules found for file={norm_file or '<any>'} method={method}"
            ),
        })

    rule_entries: list[dict[str, Any]] = []
    referenced_issues: set[int] = set()
    matched_targets: set[str] = set()

    def _rule_sort_key(r: dict[str, Any]) -> tuple[str, str, str, str]:
        kind = "required" if r.get("required_call") else "forbidden"
        target = r.get("required_call") or r.get("forbidden_call") or ""
        return (_norm_rel(r.get("file", "")), kind, target, r.get("reason", ""))

    for r in sorted(matched_rules, key=_rule_sort_key):
        req = r.get("required_call") or ""
        forb = r.get("forbidden_call") or ""
        kind = "required" if req else "forbidden"
        target = req if req else forb
        reason = r.get("reason", "")
        r_file = _norm_rel(r.get("file", ""))
        matched_targets.add(target)

        issue_refs = sorted({int(m) for m in ISSUE_REF_RE.findall(reason)})
        referenced_issues.update(issue_refs)

        theorem_info: dict[str, Any] = {
            "status": "unmapped_non_policy_rule",
            "bridge_theorem": None,
            "obligation": None,
            "lock_present": None,
            "source": None,
        }
        if target.startswith("policy."):
            go_func = target.split(".", 1)[1]
            m_entry = manifest_by_func.get(go_func)
            if m_entry is None:
                theorem_info["status"] = "unresolved_policy_manifest"
                unresolved.append({
                    "kind": "missing_policy_manifest_entry",
                    "target": target,
                    "detail": f"{target} is not listed in ci/policy_manifest.json",
                })
            else:
                b_thm = m_entry.get("bridge_theorem")
                oblig = m_entry.get("obligation")
                lock_ok = (b_thm in locked_theorems) if locks_raw is not None else None
                status = "mapped_and_locked" if lock_ok else (
                    "mapped_lock_file_missing" if lock_ok is None else "mapped_missing_from_theorem_locks"
                )
                if lock_ok is False:
                    unresolved.append({
                        "kind": "missing_theorem_lock",
                        "target": target,
                        "detail": f"Bridge theorem {b_thm} missing from ci/theorem_locks.json",
                    })
                theorem_info = {
                    "status": status,
                    "bridge_theorem": b_thm,
                    "obligation": oblig,
                    "lock_present": lock_ok,
                    "source": "ci/policy_manifest.json",
                }

        rule_entries.append({
            "file": r_file,
            "method": method,
            "kind": kind,
            "target": target,
            "reason": reason,
            "reference_issues": issue_refs,
            "theorem": theorem_info,
            "source": "ci/policy_wiring_rules.gen.json",
        })

    # Collect related issue contracts (reference-only; never attesting runtime pass)
    related_contracts: list[dict[str, Any]] = []
    seen_contract_issues: set[int] = set()
    target_bare = {t.split(".")[-1] for t in matched_targets if t}

    for rel_cp, cdata in all_contracts:
        iss = cdata.get("issue")
        if not isinstance(iss, int):
            continue
        match_reasons: list[str] = []
        if iss in referenced_issues:
            match_reasons.append(f"cited_in_rule_reason:#{iss}")
        callsites = cdata.get("required_production_callsites", [])
        cs_patterns: list[str] = []
        for cs in callsites:
            cs_file = _norm_rel(cs.get("file", ""))
            cs_pat = cs.get("pattern", "")
            cs_patterns.append(f"{cs_file}:{cs_pat}")
            if effective_file and cs_file == effective_file and method in cs_pat:
                match_reasons.append(f"callsite_method:{cs_file}")
            elif any(sym and sym in cs_pat for sym in target_bare):
                match_reasons.append(f"callsite_symbol:{cs_pat}")
        if match_reasons and iss not in seen_contract_issues:
            seen_contract_issues.add(iss)
            sources.append(rel_cp)
            related_contracts.append({
                "issue": iss,
                "reference_only": True,
                "match_reasons": sorted(set(match_reasons)),
                "test_pkg": cdata.get("test_pkg"),
                "test_file": cdata.get("test_file"),
                "repro_test": cdata.get("repro_test"),
                "required_production_callsites": callsites,
                "scope_note": (
                    "Regression contract verifies its targeted invariant only; "
                    "not a whole-handler pass attestation."
                ),
                "source": rel_cp,
            })

    related_contracts.sort(key=lambda x: (x["issue"], x.get("repro_test") or ""))
    unresolved.sort(key=lambda x: (x["kind"], x.get("target", ""), x["detail"]))

    return {
        "query": {"file": norm_file, "resolved_file": effective_file, "method": method},
        "read_only": True,
        "verification_disclaimer": (
            "Static read-only SSOT reverse lookup. Presence of a theorem mapping, lock, "
            "or issue regression test does NOT attest that proofs or tests currently pass."
        ),
        "handler_verification_status": "not_executed_static_lookup_only",
        "rules": rule_entries,
        "related_issue_contracts": related_contracts,
        "ambiguous_candidates": ambiguous_candidates,
        "unresolved": unresolved,
        "missing_inputs": sorted(set(missing_inputs)),
        "sources": sorted(set(sources)),
    }


def format_text(rep: dict[str, Any]) -> str:
    q = rep["query"]
    lines = [
        f"Pre-Edit Method Contract Lookup — file={q['file'] or '<any>'} method={q['method']}",
        f"Note: {rep['verification_disclaimer']}",
        f"Handler verification status: {rep['handler_verification_status']}",
    ]
    if rep["ambiguous_candidates"]:
        lines.append("\n[AMBIGUOUS CANDIDATES — specify --file to disambiguate]")
        for c in rep["ambiguous_candidates"]:
            lines.append(f"  - {c['file']} :: {c['method']}")
    if rep["missing_inputs"]:
        lines.append("\n[MISSING INPUTS]")
        for m in rep["missing_inputs"]:
            lines.append(f"  - {m}")
    lines.append(f"\n[WIRING RULES ({len(rep['rules'])})]")
    for r in rep["rules"]:
        thm = r["theorem"]
        thm_desc = (
            f"{thm['bridge_theorem']} (obligation={thm['obligation']}, status={thm['status']})"
            if thm["bridge_theorem"]
            else f"<none> (status={thm['status']})"
        )
        lines.append(f"  - [{r['kind'].upper()}] {r['target']}  ({r['file']})")
        lines.append(f"      reason : {r['reason']}")
        lines.append(f"      theorem: {thm_desc}")
        if r["reference_issues"]:
            refs = ", ".join(f"#{i}" for i in r["reference_issues"])
            lines.append(f"      ref_issues (reference-only): {refs}")
    if rep["related_issue_contracts"]:
        lines.append(f"\n[RELATED ISSUE CONTRACTS — REFERENCE ONLY ({len(rep['related_issue_contracts'])})]")
        for c in rep["related_issue_contracts"]:
            lines.append(
                f"  - #{c['issue']} | {c['repro_test']} ({c['test_pkg']} :: {c['test_file']})"
            )
            lines.append(f"      matched: {', '.join(c['match_reasons'])} | source: {c['source']}")
            lines.append(f"      scope  : {c['scope_note']}")
    if rep["unresolved"]:
        lines.append(f"\n[UNRESOLVED ({len(rep['unresolved'])})]")
        for u in rep["unresolved"]:
            lines.append(f"  - {u['kind']}: {u['detail']}")
    lines.append(f"\n[SOURCES] {', '.join(rep['sources']) if rep['sources'] else '<none>'}")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Read-only reverse lookup of Go method SSOT wiring rules, Lean theorems, and related issue contracts (#152)."
    )
    ap.add_argument("--repo-root", default=str(DEFAULT_ROOT), help="Repository root (default: LeanRein root)")
    ap.add_argument("--file", dest="file_path", default=None, help="Relative Go file path (e.g. internal/run/control.go)")
    ap.add_argument("--method", default=None, help="Go function/method name (e.g. CancelRun)")
    ap.add_argument("--json", action="store_true", help="Emit structured JSON output")
    ap.add_argument("positional", nargs="*", help="Optional positional: <method> OR <file> <method>")
    args = ap.parse_args()

    file_path = args.file_path
    method = args.method
    if len(args.positional) == 1 and method is None:
        method = args.positional[0]
    elif len(args.positional) == 2 and file_path is None and method is None:
        file_path, method = args.positional[0], args.positional[1]
    elif args.positional:
        print("FAIL: invalid positional arguments; use [--file <path>] --method <name> or <file> <method>", file=sys.stderr)
        return 2

    if not method:
        print("FAIL: --method is required", file=sys.stderr)
        return 2

    rep = query_method_contract(pathlib.Path(args.repo_root), method=method, file_path=file_path)
    if args.json:
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    else:
        print(format_text(rep))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
