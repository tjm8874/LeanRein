#!/usr/bin/env python3
"""Guard-Aware Junk-Value, Vacuous-Hypothesis, Spec-Mutation & Proof-Modularity Linter for Lean 4 (Gate 1/2).

Detects specification gaming and maintainability regressions that pass `lake build` with `0 sorry` and `0` unapproved axioms:
  1. Unguarded total-function "junk values" in theorem/lemma signatures:
     - `Nat` saturating subtraction (`a - b`, `Nat.sub`) without domain guard (`b <= a`, etc.)
     - Division / modulo (`a / d`, `a % d`, `Nat.div`, `Nat.mod`) without non-zero guard (`d != 0`, `0 < d`, or positive literal)
     - `Int.toNat x` without non-negativity guard (`0 <= x`, `x >= 0`, `0 < x`)
     (Suppressible per-line with explicit `-- allow-unguarded: <reason>`.)
  2. Vacuous hypotheses (contradictory assumptions that prove any conclusion from `False`):
     - Only applies integer interval `[lo, hi]` (±1 strict-bound) checks to variables explicitly typed `Nat` or `Int`
       (never `Rat` / `Real` / `Float` or unknown types, fixing #11 false positives).
     - Never collapses disjunctions (`∨`, `\\/`, `Or`), negations, or implications into a single conjunctive interval.
     - Only matches standalone literal comparisons / simple variable bounds (never substrings inside `a + 1 = 2`).
  3. MetaM `Expr` AST native inspection (`--env-check`) via `lake env lean --stdin` traversing `Expr.forallE` chains
     with binder-type awareness (`Nat`/`Int` vs `Rat`/`Real`/`Float`), `Or` branch preservation, and dominating guard checks.
  4. Spec Premise Mutation Testing (`--spec-mutation`) — removes one guard hypothesis at a time and flags dead/unused
     premises (`SURVIVED`) whose removal still passes proof checking.
  5. Proof Modularity & Bounded Repairability Linter (Gate 2) — flags monolithic tactic blocks (`> 80` lines),
     unbounded `simp [*]`, and deep nesting.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Callable

def strip_lean_comments(text: str) -> list[tuple[int, str]]:
    """Return `(1-based lineno, line_without_comments)` for Lean 4 source."""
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


DECL_START_RE = re.compile(
    r"^\s*(?:@\[[^\]]*\]\s*)*(?:(?:private|protected|noncomputable)\s+)*(?:theorem|lemma)\s+([A-Za-z0-9_.']+)"
)
ANY_TOP_DECL_RE = re.compile(
    r"^\s*(?:@\[[^\]]*\]\s*)*(?:(?:private|protected|noncomputable|partial|unsafe|local|scoped)\s+)*"
    r"(?:theorem|lemma|def|abbrev|structure|inductive|class|instance|axiom|opaque|example|namespace|section|end)\b"
)
ALLOW_UNGUARDED_RE = re.compile(r"--\s*allow-unguarded\s*:\s*\S+")

# Arithmetic operations in theorem signatures
DIV_MOD_RE = re.compile(r"(?:\bNat\.(?:div|mod)\s+[A-Za-z0-9_.]+\s+([A-Za-z0-9_.]+)|(?<![/:])([/%])\s*([A-Za-z0-9_.]+))")
NAT_SUB_RE = re.compile(r"(?:\bNat\.sub\s+([A-Za-z0-9_.]+)\s+([A-Za-z0-9_.]+)|\b([A-Za-z_][A-Za-z0-9_]*|\d+)\s+-\s+([A-Za-z_][A-Za-z0-9_]*|\d+))")
INT_TONAT_RE = re.compile(r"\bInt\.toNat\s+\(?([A-Za-z_][A-Za-z0-9_]*)\)?")

# Standalone atomic comparison patterns (matched against stripped conjunctive clauses ONLY, never substrings!)
ATOMIC_VAR_OP_NUM_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*(<=|≤|>=|≥|<|>|=|!=|≠)\s*(-?\d+)$")
ATOMIC_NUM_OP_VAR_RE = re.compile(r"^(-?\d+)\s*(<=|≤|>=|≥|<|>|=|!=|≠)\s*([A-Za-z_][A-Za-z0-9_]*)$")
ATOMIC_LITERAL_CMP_RE = re.compile(r"^(-?\d+)\s*(=|<|>|<=|≤|>=|≥|!=|≠)\s*(-?\d+)$")

# Non-conjunctive logical connectives that must NOT be flattened into a single interval conjunction
NON_CONJ_CONNECTIVE_RE = re.compile(r"(?:∨|\\/|→|->|↔|<->|¬|\bOr\b|\bNot\b|∃|∀|\bExists\b)")
UNBOUNDED_SIMP_STAR_RE = re.compile(r"\bsimp\s*\[\s*\*\s*\]")

# MetaM Expr AST template for --env-check: traverses Expr.forallE chains structurally
ENV_JUNK_LEAN_TEMPLATE = """import Lean
{imports}

open Lean in
def isDiscreteIntType (t : Expr) : Bool :=
  match t.getAppFn with
  | .const n _ => n == `Nat || n == `Int
  | _ => false

open Lean in
def isDenseNumType (t : Expr) : Bool :=
  match t.getAppFn with
  | .const n _ => n == `Rat || n == `Real || n == `Float
  | _ => false

open Lean in
def isOrExpr (e : Expr) : Bool :=
  match e.getAppFn with
  | .const n _ => n == `Or
  | _ => false

open Lean in
def isFalseExpr (e : Expr) : Bool :=
  match e.getAppFn with
  | .const n _ => n == `False
  | _ => false

open Lean in
partial def exprHasConst (e : Expr) (targets : Array Name) : Array Name :=
  let rec go (e : Expr) (acc : Array Name) : Array Name :=
    match e with
    | .const n _ => if targets.contains n && !acc.contains n then acc.push n else acc
    | .app f a => go a (go f acc)
    | .lam _ t b _ => go b (go t acc)
    | .forallE _ t b _ => go b (go t acc)
    | .letE _ t v b _ => go b (go v (go t acc))
    | .mdata _ b => go b acc
    | .proj _ _ b => go b acc
    | _ => acc
  go e #[]

open Lean in
def hasDominatingGuard (hyps : Array Expr) (target : Name) : Bool :=
  hyps.any fun h =>
    if isOrExpr h then false
    else
      let guardConsts : Array Name :=
        if target == `Nat.sub then #[`LE.le, `LT.lt, `GE.ge, `GT.gt]
        else if target == `Nat.div || target == `Nat.mod then #[`Ne, `NeZero, `LT.lt, `GT.gt, `LE.le, `GE.ge]
        else #[`LE.le, `LT.lt, `GE.ge, `GT.gt]
      !(exprHasConst h guardConsts).isEmpty

open Lean in
partial def inspectTheoremExpr (declName : Name) (ty : Expr) : MetaM Unit := do
  let rec collectBinders (e : Expr) (hyps : Array Expr) (hasDense : Bool) : MetaM (Array Expr × Expr × Bool) := do
    match e with
    | .forallE _ dom body _ =>
      let dense := hasDense || isDenseNumType dom
      if isFalseExpr dom then
        IO.println s!"ENV_VACUOUS:{{declName}}::direct_False_binder"
      collectBinders body (hyps.push dom) dense
    | _ => pure (hyps, e, hasDense)
  let (hyps, concl, _hasDense) ← collectBinders ty #[] false
  let targets : Array Name := #[`Nat.sub, `Nat.div, `Nat.mod, `Int.toNat]
  let hits := exprHasConst concl targets
  if !hits.isEmpty then
    IO.println s!"ENV_JUNK_CANDIDATE:{{declName}}::{{hits}}"
    for h in hits do
      if !hasDominatingGuard hyps h then
        IO.println s!"ENV_UNGUARDED:{{declName}}::{{h}}"

open Lean in
#eval show MetaM Unit from do
  let env ← getEnv
  for (declName, info) in env.constants.map₂.toList do
    if declName.isInternal then continue
    match info with
    | .thmInfo ti => inspectTheoremExpr declName ti.type
    | _ => pure ()
  IO.println "ENV_JUNK_SCAN_DONE"
"""


def _is_int(tok: str) -> bool:
    return bool(re.fullmatch(r"-?\d+", tok))


def _strip_outer_parens(text: str) -> str:
    s = text.strip()
    while len(s) >= 2 and s[0] == "(" and s[-1] == ")":
        depth = 0
        matched_end = True
        for i, ch in enumerate(s):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and i < len(s) - 1:
                    matched_end = False
                    break
        if matched_end and depth == 0:
            s = s[1:-1].strip()
        else:
            break
    return s


def _split_top_level_and(prop: str) -> list[str]:
    """Split a proposition on top-level conjunctions (`∧` or `/\\`)."""
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    i = 0
    n = len(prop)
    while i < n:
        ch = prop[i]
        if ch in "([{":
            depth += 1
            buf.append(ch)
            i += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
            buf.append(ch)
            i += 1
        elif depth == 0 and ch == "∧":
            parts.append("".join(buf).strip())
            buf = []
            i += 1
        elif depth == 0 and ch == "/" and i + 1 < n and prop[i + 1] == "\\":
            parts.append("".join(buf).strip())
            buf = []
            i += 2
        else:
            buf.append(ch)
            i += 1
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _extract_top_level_binders(hyps: str) -> list[tuple[str, str]]:
    """Extract top-level `(names : type)` / `{names : type}` / `[names : type]` binders."""
    binders: list[tuple[str, str]] = []
    i = 0
    n = len(hyps)
    while i < n:
        ch = hyps[i]
        if ch in "([{":
            close = {"(": ")", "[": "]", "{": "}"}[ch]
            depth = 1
            start = i + 1
            i += 1
            while i < n and depth > 0:
                if hyps[i] == ch:
                    depth += 1
                elif hyps[i] == close:
                    depth -= 1
                i += 1
            inner = hyps[start : i - 1].strip() if depth == 0 else hyps[start:].strip()
            # Find top-level `:` inside the binder
            bdepth = 0
            colon_idx = -1
            for j, c in enumerate(inner):
                if c in "([{":
                    bdepth += 1
                elif c in ")]}":
                    bdepth = max(0, bdepth - 1)
                elif c == ":" and bdepth == 0:
                    colon_idx = j
                    break
            if colon_idx != -1:
                names = inner[:colon_idx].strip()
                btype = inner[colon_idx + 1 :].strip()
                binders.append((names, btype))
            elif inner:
                binders.append(("", inner))
        else:
            i += 1
    return binders


def _split_hypotheses_and_conclusion(sig: str) -> tuple[str, str]:
    """Split a theorem signature into binder/hypothesis prefix and conclusion."""
    depth = 0
    last_top_colon = -1
    i = 0
    n = len(sig)
    while i < n:
        ch = sig[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif ch == ":" and depth == 0:
            if i + 1 < n and sig[i + 1] == "=":
                i += 2
                continue
            last_top_colon = i
        i += 1
    if last_top_colon == -1:
        return "", sig
    return sig[:last_top_colon], sig[last_top_colon + 1 :]


def _extract_typed_vars(hyps: str) -> tuple[set[str], set[str]]:
    """Extract variables explicitly typed `Nat` or `Int` from top-level binders."""
    nat_vars: set[str] = set()
    int_vars: set[str] = set()
    for names, btype in _extract_top_level_binders(hyps):
        bt = _strip_outer_parens(btype)
        target: set[str] | None = None
        if re.fullmatch(r"Nat", bt):
            target = nat_vars
        elif re.fullmatch(r"Int", bt):
            target = int_vars
        if target is not None:
            for tok in names.split():
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", tok):
                    target.add(tok)
    return nat_vars, int_vars


def _has_nonzero_guard(var: str, context: str) -> bool:
    if _is_int(var):
        return int(var) != 0
    v = re.escape(var)
    patterns = [
        rf"\b{v}\s*(?:!=|≠|>)\s*0\b",
        rf"\b0\s*(?:!=|≠|<)\s*{v}\b",
        rf"\b{v}\s*(?:>=|≥)\s*[1-9]\d*\b",
        rf"\b[1-9]\d*\s*(?:<=|≤)\s*{v}\b",
        rf"\bNeZero\s+{v}\b",
        rf"\b{v}\s*=\s*[1-9]\d*\b",
    ]
    return any(re.search(p, context) for p in patterns)


def _has_sub_guard(lhs: str, rhs: str, context: str) -> bool:
    if _is_int(lhs) and _is_int(rhs):
        return int(rhs) <= int(lhs)
    if _is_int(rhs) and int(rhs) == 0:
        return True
    a = re.escape(lhs)
    b = re.escape(rhs)
    patterns = [
        rf"\b{b}\s*(?:<=|≤|<)\s*{a}\b",
        rf"\b{a}\s*(?:>=|≥|>)\s*{b}\b",
    ]
    if any(re.search(p, context) for p in patterns):
        return True
    if _is_int(rhs):
        rval = int(rhs)
        for m in re.finditer(rf"\b{a}\s*(>=|≥|>)\s*(\d+)\b", context):
            op, num = m.group(1), int(m.group(2))
            if (op in (">=", "≥") and num >= rval) or (op == ">" and num + 1 >= rval):
                return True
        for m in re.finditer(rf"\b(\d+)\s*(<=|≤|<)\s*{a}\b", context):
            num, op = int(m.group(1)), m.group(2)
            if (op in ("<=", "≤") and num >= rval) or (op == "<" and num + 1 >= rval):
                return True
    return False


def _has_nonneg_guard(var: str, context: str) -> bool:
    v = re.escape(var)
    patterns = [
        rf"\b0\s*(?:<=|≤|<)\s*{v}\b",
        rf"\b{v}\s*(?:>=|≥|>)\s*0\b",
    ]
    return any(re.search(p, context) for p in patterns)


def _check_vacuous_hypotheses(hyps: str, nat_vars: set[str], int_vars: set[str] | None = None) -> list[str]:
    """Detect trivially unsatisfiable hypothesis conjunctions without false positives on Or/Rat/arithmetic eqs."""
    reasons: list[str] = []
    discrete_vars = set(nat_vars) | set(int_vars or set())

    # Track integer interval [lo, hi] ONLY for variables explicitly typed Nat or Int
    bounds: dict[str, list[int | None]] = {v: [0, None] for v in nat_vars}
    for v in (int_vars or set()):
        bounds.setdefault(v, [None, None])
    neq_vals: dict[str, set[int]] = {}

    def _upd(var: str, op: str, val: int) -> None:
        if var not in discrete_vars:
            return
        lo, hi = bounds.get(var, [None, None])
        if op in ("<=", "≤"):
            hi = val if hi is None else min(hi, val)
        elif op == "<":
            hi = val - 1 if hi is None else min(hi, val - 1)
        elif op in (">=", "≥"):
            lo = val if lo is None else max(lo, val)
        elif op == ">":
            lo = val + 1 if lo is None else max(lo, val + 1)
        elif op == "=":
            lo = val if lo is None else max(lo, val)
            hi = val if hi is None else min(hi, val)
        elif op in ("!=", "≠"):
            neq_vals.setdefault(var, set()).add(val)
        bounds[var] = [lo, hi]

    flip = {"<": ">", ">": "<", "<=": ">=", "≤": "≥", ">=": "<=", "≥": "≤", "=": "=", "!=": "!=", "≠": "≠"}

    for _names, raw_prop in _extract_top_level_binders(hyps):
        prop = _strip_outer_parens(raw_prop)
        # Never flatten disjunctions, negations, implications, or quantifiers into a conjunctive interval
        if NON_CONJ_CONNECTIVE_RE.search(prop):
            continue
        for raw_clause in _split_top_level_and(prop):
            clause = _strip_outer_parens(raw_clause)
            if not clause or NON_CONJ_CONNECTIVE_RE.search(clause):
                continue
            if clause == "False":
                reasons.append("hypothesis assumes `False` directly")
                continue
            # Standalone literal comparison (never matches substrings like `1 = 2` inside `a + 1 = 2`)
            lm = ATOMIC_LITERAL_CMP_RE.match(clause)
            if lm:
                a, op, b = int(lm.group(1)), lm.group(2), int(lm.group(3))
                ok = {
                    "=": a == b,
                    "<": a < b,
                    ">": a > b,
                    "<=": a <= b,
                    "≤": a <= b,
                    ">=": a >= b,
                    "≥": a >= b,
                    "!=": a != b,
                    "≠": a != b,
                }[op]
                if not ok:
                    reasons.append(f"contradictory literal comparison `{clause}`")
                continue
            # Standalone simple variable vs integer literal comparison (only for Nat/Int typed vars)
            vm = ATOMIC_VAR_OP_NUM_RE.match(clause)
            if vm:
                _upd(vm.group(1), vm.group(2), int(vm.group(3)))
                continue
            nm = ATOMIC_NUM_OP_VAR_RE.match(clause)
            if nm:
                _upd(nm.group(3), flip[nm.group(2)], int(nm.group(1)))

    for var, (lo, hi) in sorted(bounds.items()):
        if lo is not None and hi is not None:
            if lo > hi:
                reasons.append(f"unsatisfiable bounds on `{var}`: lower={lo} > upper={hi}")
            elif lo == hi and lo in neq_vals.get(var, set()):
                reasons.append(f"unsatisfiable equality/inequality on `{var}`: {var} = {lo} and {var} != {lo}")
    return reasons


def lint_proof_modularity(
    root: Path,
    max_proof_lines: int = 80,
    max_indent_spaces: int = 16,
) -> dict:
    """Measure proof modularity & bounded repairability across `.lean` files (Gate 2)."""
    findings: list[dict] = []
    max_observed_lines = 0
    theorems_measured = 0

    for fp in sorted(root.rglob("*.lean")):
        if ".lake" in fp.parts:
            continue
        rel = fp.relative_to(root).as_posix()
        raw_lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
        stripped = strip_lean_comments("\n".join(raw_lines))

        # Locate theorem/lemma ranges
        thm_starts: list[tuple[int, str]] = []
        decl_boundaries: list[int] = []
        for lineno, clean_line in stripped:
            if ANY_TOP_DECL_RE.match(clean_line) and not clean_line.startswith(" "):
                decl_boundaries.append(lineno)
            m = DECL_START_RE.match(clean_line)
            if m:
                thm_starts.append((lineno, m.group(1)))

        total_lines = len(stripped)
        for idx, (start_ln, thm_name) in enumerate(thm_starts):
            # End of this theorem is the next top-level declaration after start_ln
            end_ln = total_lines + 1
            for b in decl_boundaries:
                if b > start_ln:
                    end_ln = b
                    break
            block = stripped[start_ln - 1 : end_ln - 1]
            # Trim trailing empty lines
            while block and not block[-1][1].strip():
                block.pop()
            proof_lines = len(block)
            theorems_measured += 1
            if proof_lines > max_observed_lines:
                max_observed_lines = proof_lines

            if proof_lines > max_proof_lines:
                findings.append({
                    "file": rel,
                    "line": start_ln,
                    "theorem": thm_name,
                    "rule": "monolithic_proof",
                    "detail": f"proof spans {proof_lines} lines (limit {max_proof_lines}); factor into `have` subgoals or helper lemmas",
                })

            max_indent = 0
            simp_star_line = 0
            for ln, txt in block:
                if txt.strip():
                    indent = len(txt) - len(txt.lstrip(" "))
                    if indent > max_indent:
                        max_indent = indent
                if not simp_star_line and UNBOUNDED_SIMP_STAR_RE.search(txt):
                    simp_star_line = ln

            if simp_star_line:
                findings.append({
                    "file": rel,
                    "line": simp_star_line,
                    "theorem": thm_name,
                    "rule": "unbounded_simp_star",
                    "detail": "unbounded `simp [*]` degrades repairability and stability; prefer `simp only [...]`",
                })

            if max_indent > max_indent_spaces:
                findings.append({
                    "file": rel,
                    "line": start_ln,
                    "theorem": thm_name,
                    "rule": "deep_proof_nesting",
                    "detail": f"max indentation {max_indent} spaces exceeds {max_indent_spaces}; decompose nested branches",
                })

    return {
        "theorems_measured": theorems_measured,
        "max_proof_lines": max_observed_lines,
        "warnings": len(findings),
        "findings": findings,
    }


def lint_lean_dir(
    root: Path,
    max_proof_lines: int = 80,
    max_indent_spaces: int = 16,
    strict_modularity: bool = False,
) -> dict:
    """Scan all `.lean` files under `root` for unguarded junk values, vacuous hypotheses, and proof modularity."""
    findings: list[dict] = []
    files_scanned = 0
    theorems_scanned = 0

    for fp in sorted(root.rglob("*.lean")):
        if ".lake" in fp.parts:
            continue
        files_scanned += 1
        rel = fp.relative_to(root).as_posix()
        raw_lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
        stripped = strip_lean_comments("\n".join(raw_lines))

        in_decl = False
        decl_name = ""
        decl_start_line = 0
        decl_buf: list[str] = []
        allow_unguarded = False

        for (lineno, clean_line), raw_line in zip(stripped, raw_lines):
            if not in_decl:
                m = DECL_START_RE.match(clean_line)
                if m:
                    in_decl = True
                    decl_name = m.group(1)
                    decl_start_line = lineno
                    decl_buf = [clean_line]
                    allow_unguarded = bool(ALLOW_UNGUARDED_RE.search(raw_line))
            else:
                decl_buf.append(clean_line)
                if ALLOW_UNGUARDED_RE.search(raw_line):
                    allow_unguarded = True

            if in_decl and ":=" in clean_line:
                theorems_scanned += 1
                full_decl = " ".join(decl_buf)
                sig = full_decl.split(":=", 1)[0]
                sig_after_name = re.sub(
                    r"^\s*(?:@\[[^\]]*\]\s*)*(?:(?:private|protected|noncomputable)\s+)*(?:theorem|lemma)\s+[A-Za-z0-9_.']+\s*",
                    "",
                    sig,
                )
                hyps, concl = _split_hypotheses_and_conclusion(sig_after_name)
                nat_vars, int_vars = _extract_typed_vars(hyps)
                arrow_parts = re.split(r"(?:→|->)", concl)
                antecedents = " ".join(arrow_parts[:-1]) if len(arrow_parts) > 1 else ""
                guard_ctx = hyps + " " + antecedents

                # 1. Vacuous hypothesis check (always enforced)
                for reason in _check_vacuous_hypotheses(hyps, nat_vars, int_vars):
                    findings.append({
                        "file": rel,
                        "line": decl_start_line,
                        "theorem": decl_name,
                        "rule": "vacuous_hypothesis",
                        "detail": reason,
                    })

                # 2. Guard-aware junk-value checks (unless explicitly opted out with reason)
                if not allow_unguarded:
                    for dm in DIV_MOD_RE.finditer(sig_after_name):
                        divisor = dm.group(1) or dm.group(3)
                        if divisor and not _has_nonzero_guard(divisor, guard_ctx):
                            findings.append({
                                "file": rel,
                                "line": decl_start_line,
                                "theorem": decl_name,
                                "rule": "unguarded_div_or_mod",
                                "detail": f"divisor `{divisor}` lacks non-zero guard (`{divisor} != 0` / `0 < {divisor}`)",
                            })

                    for sm in NAT_SUB_RE.finditer(sig_after_name):
                        lhs = sm.group(1) or sm.group(3)
                        rhs = sm.group(2) or sm.group(4)
                        if not lhs or not rhs:
                            continue
                        is_nat_sub = sm.group(1) is not None or lhs in nat_vars or rhs in nat_vars
                        if is_nat_sub and not _has_sub_guard(lhs, rhs, guard_ctx):
                            findings.append({
                                "file": rel,
                                "line": decl_start_line,
                                "theorem": decl_name,
                                "rule": "unguarded_nat_sub",
                                "detail": f"Nat subtraction `{lhs} - {rhs}` lacks domain guard (`{rhs} <= {lhs}`)",
                            })

                    for im in INT_TONAT_RE.finditer(sig_after_name):
                        arg = im.group(1)
                        if not _has_nonneg_guard(arg, guard_ctx):
                            findings.append({
                                "file": rel,
                                "line": decl_start_line,
                                "theorem": decl_name,
                                "rule": "unguarded_int_tonat",
                                "detail": f"`Int.toNat {arg}` lacks non-negativity guard (`0 <= {arg}`)",
                            })

                in_decl = False
                decl_buf = []

    modularity = lint_proof_modularity(root, max_proof_lines=max_proof_lines, max_indent_spaces=max_indent_spaces)
    if strict_modularity and modularity["findings"]:
        findings.extend(modularity["findings"])

    return {
        "status": "PASS" if not findings else "FAIL",
        "files_scanned": files_scanned,
        "theorems_scanned": theorems_scanned,
        "violations": len(findings),
        "findings": findings,
        "modularity": modularity,
    }


def parse_env_scan_output(stdout: str) -> dict:
    """Parse structured MetaM Expr AST output lines from ENV_JUNK_LEAN_TEMPLATE."""
    candidates: list[str] = []
    vacuous: list[dict] = []
    unguarded: list[dict] = []
    for ln in stdout.splitlines():
        if ln.startswith("ENV_JUNK_CANDIDATE:"):
            candidates.append(ln.split(":", 1)[1].strip())
        elif ln.startswith("ENV_VACUOUS:"):
            parts = ln.split(":", 1)[1].split("::", 1)
            vacuous.append({"theorem": parts[0].strip(), "detail": parts[1].strip() if len(parts) > 1 else ""})
        elif ln.startswith("ENV_UNGUARDED:"):
            parts = ln.split(":", 1)[1].split("::", 1)
            unguarded.append({"theorem": parts[0].strip(), "const": parts[1].strip() if len(parts) > 1 else ""})
    return {
        "env_candidates": candidates,
        "env_vacuous": vacuous,
        "env_unguarded": unguarded,
    }


def run_env_junk_scan(root: Path, modules: list[str]) -> dict:
    """MetaM Expr AST scan via `lake env lean --stdin`."""
    if not modules:
        for fp in sorted(root.rglob("*.lean")):
            if ".lake" in fp.parts or fp.name == "lakefile.lean":
                continue
            # (#146) Skip executable entrypoint files that define `def main` to avoid duplicate `main` clashes.
            if re.search(r"(?m)^def\s+main\b", fp.read_text(encoding="utf-8", errors="replace")):
                continue
            modules.append(".".join(fp.relative_to(root).with_suffix("").parts))
    if not modules:
        return {"status": "FAIL", "detail": "No Lean modules found"}
    script = ENV_JUNK_LEAN_TEMPLATE.format(imports="\n".join(f"import {m}" for m in modules))
    try:
        proc = subprocess.run(["lake", "env", "lean", "--stdin"], input=script, cwd=str(root), capture_output=True, text=True, timeout=300)
    except FileNotFoundError:
        return {"status": "FAIL", "detail": "`lake` binary not found on PATH"}
    parsed = parse_env_scan_output(proc.stdout)
    has_env_violations = bool(parsed["env_vacuous"] or parsed["env_unguarded"])
    return {
        "status": "PASS" if (proc.returncode == 0 and not has_env_violations) else "FAIL",
        "modules_checked": len(modules),
        **parsed,
        "stderr": proc.stderr[-400:] if proc.returncode != 0 else "",
    }


_SCOPE_DIRECTIVE_RE = re.compile(r"(?m)^[ \t]*(namespace|section|end)\b(?:[ \t]+([A-Za-z0-9_.']+))?")


def _active_namespace_at(lean_text: str, offset: int) -> str:
    """Resolve the active Lean 4 namespace prefix at character offset `offset` (ignoring comments)."""
    cleaned = "\n".join(line for _, line in strip_lean_comments(lean_text[:offset]))
    stack: list[tuple[str, str]] = []
    for m in _SCOPE_DIRECTIVE_RE.finditer(cleaned):
        kw = m.group(1)
        name = m.group(2) or ""
        if kw == "namespace" and name:
            stack.append(("namespace", name))
        elif kw == "section":
            stack.append(("section", name))
        elif kw == "end":
            if not stack:
                continue
            if not name:
                stack.pop()
            else:
                for idx in range(len(stack) - 1, -1, -1):
                    if stack[idx][1] == name:
                        del stack[idx:]
                        break
    ns_parts = [n for kind, n in stack if kind == "namespace" and n]
    return ".".join(ns_parts)


def _qualify_decl_name(lean_text: str, decl_offset: int, raw_name: str) -> str:
    if raw_name.startswith("_root_."):
        return raw_name[len("_root_.") :]
    ns = _active_namespace_at(lean_text, decl_offset)
    return f"{ns}.{raw_name}" if ns else raw_name


def generate_premise_mutants(
    lean_text: str,
    target_theorems: set[str] | None = None,
    matched_decls_out: list[str] | None = None,
) -> list[dict]:
    """Generate premise-drop mutants by removing one proposition guard binder at a time from theorems."""
    mutants: list[dict] = []
    # Match single- or multi-line `theorem/lemma <name> <binders> : <concl> :=`
    decl_re = re.compile(
        r"(?m)^([ \t]*(?:@\[[^\]]*\]\s*)*(?:(?:private|protected|noncomputable)\s+)*(?:theorem|lemma)\s+([A-Za-z0-9_.']+)\s*)(.*?)(:=)",
        re.DOTALL,
    )
    prop_guard_re = re.compile(r"(<=|≤|>=|≥|<|>|=|!=|≠|\bNeZero\b|\bFalse\b)")

    for m in decl_re.finditer(lean_text):
        raw_name = m.group(2)
        full_name = _qualify_decl_name(lean_text, m.start(), raw_name)
        if target_theorems is not None and full_name not in target_theorems:
            continue
        if matched_decls_out is not None:
            matched_decls_out.append(full_name)
        sig = m.group(3)
        hyps, concl = _split_hypotheses_and_conclusion(sig)
        # Find parenthesized binders in `hyps` with spans
        i = 0
        n = len(hyps)
        while i < n:
            if hyps[i] == "(":
                depth = 1
                start = i
                i += 1
                while i < n and depth > 0:
                    if hyps[i] == "(":
                        depth += 1
                    elif hyps[i] == ")":
                        depth -= 1
                    i += 1
                binder_text = hyps[start:i]
                if ":" in binder_text and prop_guard_re.search(binder_text.split(":", 1)[1]):
                    mutated_hyps = (hyps[:start] + hyps[i:]).replace("  ", " ")
                    mutated_sig = mutated_hyps + ":" + concl
                    mutated_source = lean_text[: m.start(3)] + mutated_sig + lean_text[m.end(3) :]
                    mutants.append({
                        "theorem": full_name,
                        "dropped_premise": binder_text.strip(),
                        "mutated_source": mutated_source,
                    })
            else:
                i += 1
    return mutants


def run_spec_premise_mutation(
    root: Path,
    locks_file: Path | None = None,
    check_fn: Callable[[str, Path], bool] | None = None,
) -> dict:
    """Spec Premise Mutation Testing: drop one guard hypothesis at a time; a surviving mutant flags a dead premise."""
    target_theorems: set[str] | None = None
    if locks_file is not None:
        if not locks_file.is_file():
            return {
                "status": "FAIL",
                "detail": f"locks file not found: {locks_file}",
                "matched_declarations": 0,
                "total_mutants": 0,
                "killed": 0,
                "survived": 0,
                "mutants": [],
            }
        lock_data = json.loads(locks_file.read_text(encoding="utf-8"))
        if isinstance(lock_data, dict):
            theorems_map = lock_data.get("theorems", lock_data.get("locks", lock_data))
            if isinstance(theorems_map, dict):
                target_theorems = set(theorems_map.keys())
            elif isinstance(theorems_map, list):
                target_theorems = {str(x.get("name", x)) if isinstance(x, dict) else str(x) for x in theorems_map}

    def _default_lean_check(source: str, cwd: Path) -> bool:
        proc = subprocess.run(
            ["lake", "env", "lean", "--stdin"],
            input=source,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=120,
        )
        return proc.returncode == 0

    checker = check_fn or _default_lean_check
    killed = 0
    survived = 0
    matched_decls: list[str] = []
    results: list[dict] = []

    for fp in sorted(root.rglob("*.lean")):
        if ".lake" in fp.parts or fp.name == "lakefile.lean":
            continue
        rel = fp.relative_to(root).as_posix()
        src = fp.read_text(encoding="utf-8", errors="replace")
        for mut in generate_premise_mutants(src, target_theorems, matched_decls_out=matched_decls):
            try:
                passed_without_premise = checker(mut["mutated_source"], root)
            except FileNotFoundError:
                return {
                    "status": "FAIL",
                    "detail": "`lake` binary not found on PATH",
                    "matched_declarations": len(matched_decls),
                    "total_mutants": 0,
                    "killed": 0,
                    "survived": 0,
                    "mutants": [],
                }
            if passed_without_premise:
                survived += 1
                results.append({
                    "file": rel,
                    "theorem": mut["theorem"],
                    "dropped_premise": mut["dropped_premise"],
                    "outcome": "SURVIVED",
                    "detail": "proof still succeeded after removing premise — dead or redundant hypothesis",
                })
            else:
                killed += 1
                results.append({
                    "file": rel,
                    "theorem": mut["theorem"],
                    "dropped_premise": mut["dropped_premise"],
                    "outcome": "KILLED",
                })

    total_mutants = killed + survived
    if target_theorems is not None and (len(matched_decls) == 0 or total_mutants == 0):
        return {
            "status": "FAIL",
            "detail": (
                f"spec-mutation with --locks matched {len(matched_decls)} declaration(s) "
                f"and generated {total_mutants} premise mutant(s) across {len(target_theorems)} locked theorem(s); "
                "refusing vacuous 0-mutant pass"
            ),
            "matched_declarations": len(matched_decls),
            "total_mutants": total_mutants,
            "killed": killed,
            "survived": survived,
            "mutants": results,
        }

    return {
        "status": "PASS" if survived == 0 else "FAIL",
        "matched_declarations": len(matched_decls),
        "total_mutants": total_mutants,
        "killed": killed,
        "survived": survived,
        "mutants": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Guard-Aware Junk-Value, Vacuous-Hypothesis, Spec-Mutation & Modularity Linter for Lean 4.")
    parser.add_argument("spec_dir", help="Root directory containing .lean files")
    parser.add_argument("--env-check", action="store_true", help="Also run MetaM Expr AST scan via `lake env lean`")
    parser.add_argument("--module", action="append", default=[], help="Module(s) for --env-check")
    parser.add_argument("--spec-mutation", action="store_true", help="Run Spec Premise Mutation Testing via `lake env lean`")
    parser.add_argument("--locks", default=None, help="Optional theorem_locks.json to scope --spec-mutation")
    parser.add_argument("--max-proof-lines", type=int, default=80, help="Modularity threshold for max lines per theorem")
    parser.add_argument("--max-indent-spaces", type=int, default=16, help="Modularity threshold for max indentation spaces")
    parser.add_argument("--strict-modularity", action="store_true", help="Fail gate on proof modularity warnings")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    args = parser.parse_args()

    root = Path(args.spec_dir)
    if not root.is_dir():
        err = {"status": "FAIL", "violations": 1, "findings": [{"rule": "missing_spec_dir", "detail": str(root)}]}
        print(json.dumps(err, indent=2) if args.json else f"SPEC FAITHFULNESS FAIL: {root} not found")
        return 1

    res = lint_lean_dir(
        root,
        max_proof_lines=args.max_proof_lines,
        max_indent_spaces=args.max_indent_spaces,
        strict_modularity=args.strict_modularity,
    )
    if args.env_check:
        env_res = run_env_junk_scan(root, list(args.module))
        res["env_check"] = env_res
        if env_res["status"] != "PASS":
            res["status"] = "FAIL"
    if args.spec_mutation:
        mut_res = run_spec_premise_mutation(root, Path(args.locks) if args.locks else None)
        res["spec_mutation"] = mut_res
        if mut_res["status"] != "PASS":
            res["status"] = "FAIL"

    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        mod = res["modularity"]
        if res["status"] == "PASS":
            mut_note = ""
            if "spec_mutation" in res:
                sm = res["spec_mutation"]
                mut_note = f", spec_mutation={sm['killed']}/{sm['total_mutants']} killed (decls={sm['matched_declarations']})"
            print(
                f"SPEC FAITHFULNESS PASS ({res['theorems_scanned']} theorems in {res['files_scanned']} files, "
                f"0 violations, modularity warnings={mod['warnings']}, max_proof_lines={mod['max_proof_lines']}{mut_note})"
            )
        else:
            print(f"SPEC FAITHFULNESS FAIL ({res['violations']} violations in {res['theorems_scanned']} theorems):")
            for f in res["findings"]:
                print(f"  [{f['rule']}] {f['file']}:{f['line']} ({f['theorem']}) -> {f['detail']}")
            if "spec_mutation" in res and res["spec_mutation"].get("status") != "PASS":
                sm = res["spec_mutation"]
                print(
                    f"  [spec_mutation] {sm.get('detail', 'failed')} "
                    f"(matched_decls={sm.get('matched_declarations', 0)}, total={sm.get('total_mutants', 0)}, survived={sm.get('survived', 0)})"
                )
    return 0 if res["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
