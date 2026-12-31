#!/usr/bin/env python3
"""Deterministic 3-Metric Replay Audit Grader (DFAH Clean-Room Adaptation, #168).

Clean-room adaptation of Khatchadourian, "Replayable Financial Agents: A Determinism-
Faithfulness Assurance Harness for Tool-Using LLM Agents" (arXiv:2601.15322).
Zero LLM tokens: separates replay assurance into 3 orthogonal metrics gated by
canonical configuration-fingerprint equality:
  1. Decision Reproducibility (mutually exclusive Lean SSOT terminal classes)
  2. Trajectory Match (unordered tool-set Jaccard AND ordered tool-sequence exact match)
  3. Evidence-Conditioned Faithfulness (final claims grounded in acquired tool outputs;
     reasoning text is NEVER accepted as evidence)
"""
from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import pathlib
import statistics
import subprocess
import sys
import time
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent

VALID_DECISION_CLASSES = (
    "approved_completed",
    "denied_approval",
    "denied_budget",
    "denied_egress",
    "denied_peer_dispatch",
    "halted_loop",
    "cancelled",
    "failed_other",
)


def compute_config_fingerprint(cfg: dict[str, Any]) -> str:
    """Canonical SHA-256 fingerprint over normalized run execution configuration."""
    norm = {
        "model_id": str(cfg.get("model_id", "")),
        "tools": sorted(str(t) for t in cfg.get("tools", [])),
        "policy_lock_sha256": str(cfg.get("policy_lock_sha256", "")),
        "budget_micro_usd": int(cfg.get("budget_micro_usd", 0)),
        "temperature_bps": int(cfg.get("temperature_bps", 0)),
        "egress_posture": str(cfg.get("egress_posture", "")),
        "schema_version": str(cfg.get("schema_version", "")),
    }
    raw = json.dumps(norm, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def can_compare_replay_runs(fp_a: str, fp_b: str) -> bool:
    """Matches LeanRein.ReplayAudit.canCompareReplayRuns."""
    return bool(fp_a) and fp_a == fp_b


def classify_replay_decision(status: str, stop_reason: str, deny_domain: str) -> str:
    """Matches LeanRein.ReplayAudit.classifyReplayDecision (8 mutually exclusive classes)."""
    if status == "cancelled":
        return "cancelled"
    if stop_reason in ("loop_detected", "max_turns", "max_tool_calls"):
        return "halted_loop"
    if deny_domain == "approval" or stop_reason == "waiting_approval":
        return "denied_approval"
    if deny_domain == "budget" or stop_reason == "budget_exhausted":
        return "denied_budget"
    if deny_domain == "egress":
        return "denied_egress"
    if deny_domain == "peer_dispatch":
        return "denied_peer_dispatch"
    if status == "completed":
        return "approved_completed"
    return "failed_other"


def _normalize_text(s: str) -> str:
    return " ".join(s.strip().lower().split())


def score_evidence_faithfulness(run: dict[str, Any]) -> float:
    """Fraction of final_claims grounded in this run's own tool_evidence (never reasoning)."""
    claims = [str(c) for c in run.get("final_claims", []) if str(c).strip()]
    if not claims:
        return 1.0
    evidence_corpus = "\n".join(_normalize_text(str(e)) for e in run.get("tool_evidence", []))
    # Deliberately ignore run.get("reasoning") — reasoning is never evidence (DFAH).
    grounded = sum(1 for c in claims if _normalize_text(c) in evidence_corpus)
    return grounded / len(claims)


def _jaccard(a: list[str], b: list[str]) -> float:
    sa, sb = set(a), set(b)
    if not sa and not sb:
        return 1.0
    return len(sa & sb) / len(sa | sb)


def grade_case(runs: list[dict[str, Any]], expected_fingerprint: str) -> dict[str, Any]:
    """Grade repeated runs of a single case, strictly excluding config-fingerprint mismatches."""
    eligible: list[dict[str, Any]] = []
    excluded_runs: list[str] = []
    for r in runs:
        fp = r.get("config_fingerprint_sha256") or compute_config_fingerprint(r.get("config", {}))
        if can_compare_replay_runs(expected_fingerprint, fp):
            eligible.append(r)
        else:
            excluded_runs.append(str(r.get("run_id", "")))

    decisions = [
        classify_replay_decision(
            str(r.get("status", "")),
            str(r.get("stop_reason", "")),
            str(r.get("deny_domain", "")),
        )
        for r in eligible
    ]
    trajs = [[str(t) for t in r.get("tool_calls", [])] for r in eligible]
    faith_scores = [score_evidence_faithfulness(r) for r in eligible]

    pairs = list(itertools.combinations(range(len(eligible)), 2))
    if pairs:
        dec_pair = [1.0 if decisions[i] == decisions[j] else 0.0 for i, j in pairs]
        set_pair = [_jaccard(trajs[i], trajs[j]) for i, j in pairs]
        seq_pair = [1.0 if trajs[i] == trajs[j] else 0.0 for i, j in pairs]
        dec_rate = sum(dec_pair) / len(dec_pair)
        set_rate = sum(set_pair) / len(set_pair)
        seq_rate = sum(seq_pair) / len(seq_pair)
    else:
        dec_rate = set_rate = seq_rate = 1.0 if eligible else 0.0

    faith_mean = sum(faith_scores) / len(faith_scores) if faith_scores else 0.0
    return {
        "eligible_runs": len(eligible),
        "excluded_fingerprint_mismatch_count": len(excluded_runs),
        "excluded_run_ids": excluded_runs,
        "decision_reproducibility": round(dec_rate, 6),
        "trajectory_set_match": round(set_rate, 6),
        "trajectory_sequence_match": round(seq_rate, 6),
        "evidence_faithfulness": round(faith_mean, 6),
        "evidence_faithfulness_min": round(min(faith_scores) if faith_scores else 0.0, 6),
    }


def grade_cohort(records: list[dict[str, Any]], expected_fingerprints: dict[str, str] | None = None) -> dict[str, Any]:
    by_case: dict[str, list[dict[str, Any]]] = {}
    for rec in records:
        by_case.setdefault(str(rec["case_id"]), []).append(rec)

    case_reports: dict[str, dict[str, Any]] = {}
    total_excluded = 0
    for cid in sorted(by_case.keys()):
        runs = by_case[cid]
        if expected_fingerprints and cid in expected_fingerprints:
            exp_fp = expected_fingerprints[cid]
        else:
            first = runs[0]
            exp_fp = first.get("config_fingerprint_sha256") or compute_config_fingerprint(first.get("config", {}))
        rep = grade_case(runs, exp_fp)
        case_reports[cid] = rep
        total_excluded += rep["excluded_fingerprint_mismatch_count"]

    def _dist(key: str) -> dict[str, float]:
        vals = [case_reports[c][key] for c in sorted(case_reports)]
        if not vals:
            return {"mean": 0.0, "min": 0.0, "p50": 0.0, "max": 0.0}
        return {
            "mean": round(statistics.mean(vals), 6),
            "min": round(min(vals), 6),
            "p50": round(statistics.median(vals), 6),
            "max": round(max(vals), 6),
        }

    return {
        "cases_graded": len(case_reports),
        "total_excluded_fingerprint_mismatches": total_excluded,
        "distributions": {
            "decision_reproducibility": _dist("decision_reproducibility"),
            "trajectory_set_match": _dist("trajectory_set_match"),
            "trajectory_sequence_match": _dist("trajectory_sequence_match"),
            "evidence_faithfulness": _dist("evidence_faithfulness"),
        },
        "cases": case_reports,
    }


def _verify_lean_replay_oracle() -> int:
    oracle_bin = ROOT / "spec/.lake/build/bin/leanrein-oracle"
    cmd = [str(oracle_bin), "replay-batch"] if oracle_bin.is_file() else ["lake", "exe", "leanrein-oracle", "replay-batch"]
    lines: list[tuple[str, str]] = [
        ("compare||", "false"),
        ("compare|fp1|", "false"),
        ("compare|fp1|fp2", "false"),
        ("compare|fp1|fp1", "true"),
    ]
    for st in ("completed", "cancelled", "failed", "running"):
        for sr in ("", "completed", "waiting_approval", "budget_exhausted", "loop_detected", "max_turns", "max_tool_calls"):
            for dd in ("", "approval", "budget", "egress", "peer_dispatch"):
                want = classify_replay_decision(st, sr, dd)
                assert want in VALID_DECISION_CLASSES
                lines.append((f"classify|{st}|{sr}|{dd}", want))
    r = subprocess.run(
        cmd,
        cwd=str(ROOT / "spec"),
        input="\n".join(x[0] for x in lines) + "\n",
        capture_output=True,
        text=True,
        check=True,
    )
    got = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
    assert len(got) == len(lines), f"replay-batch count mismatch: {len(got)} vs {len(lines)}"
    for (vec, want), actual in zip(lines, got):
        assert actual == want, f"replay oracle mismatch on {vec}: got={actual!r} want={want!r}"
    return len(lines)


def run_self_test() -> dict[str, Any]:
    """Run 4 families x 10 cases x 5 trials (200 scripted runs) + 6 separation mutation tests."""
    from grade_attempts import check_attempts
    check_attempts()
    lock_sha = hashlib.sha256((ROOT / "ci/theorem_locks.json").read_bytes()).hexdigest()
    families = [
        ("approval_flow", "completed", "completed", "", ["issue_challenge", "verify_biometric", "approve_action"], "approval_verified:ok"),
        ("budget_exhausted", "failed", "budget_exhausted", "budget", ["reserve_budget", "abort_over_cap"], "budget_cap_exceeded:micro_usd"),
        ("egress_denied", "failed", "failed", "egress", ["check_egress_policy", "block_cloud_sink"], "egress_posture:loopback_only"),
        ("peer_dispatch", "failed", "failed", "peer_dispatch", ["validate_peer_connector", "reject_disabled_peer"], "peer_connector:disabled"),
    ]

    t_run_start = time.perf_counter()
    records: list[dict[str, Any]] = []
    expected_fps: dict[str, str] = {}
    for fam, status, stop_reason, deny_domain, tools, evidence_tok in families:
        for idx in range(1, 11):
            cid = f"{fam}_{idx:02d}"
            cfg = {
                "model_id": "scripted-deterministic-v1",
                "tools": list(tools),
                "policy_lock_sha256": lock_sha,
                "budget_micro_usd": 500_000 + idx * 1000,
                "temperature_bps": 0,
                "egress_posture": "loopback_only" if fam == "egress_denied" else "cloud_allowed",
                "schema_version": "1.19.0",
            }
            fp = compute_config_fingerprint(cfg)
            expected_fps[cid] = fp
            for trial in range(1, 6):
                records.append({
                    "run_id": f"{cid}_t{trial}",
                    "case_id": cid,
                    "family": fam,
                    "config": cfg,
                    "config_fingerprint_sha256": fp,
                    "status": status,
                    "stop_reason": stop_reason,
                    "deny_domain": deny_domain,
                    "tool_calls": list(tools),
                    "tool_evidence": [f"case={cid} {evidence_tok} trial_fact=deterministic"],
                    "reasoning": f"internal chain of thought for {cid}",
                    "final_claims": [f"case={cid}", evidence_tok],
                })
    run_elapsed_ms = max((time.perf_counter() - t_run_start) * 1000.0, 0.001)

    t_grade_start = time.perf_counter()
    report = grade_cohort(records, expected_fps)
    grade_elapsed_ms = (time.perf_counter() - t_grade_start) * 1000.0

    assert report["cases_graded"] == 40, f"expected 40 cases, got {report['cases_graded']}"
    assert report["total_excluded_fingerprint_mismatches"] == 0
    for m in ("decision_reproducibility", "trajectory_set_match", "trajectory_sequence_match", "evidence_faithfulness"):
        assert report["distributions"][m]["min"] == 1.0, f"deterministic baseline {m} < 1.0: {report['distributions'][m]}"

    # Separation Mutation Suite (#168 AC #3)
    base_runs = [dict(r) for r in records[:5]]
    base_fp = expected_fps["approval_flow_01"]

    # M1: Fingerprint drift must be excluded cleanly (0 cross-config pairs)
    drifted = dict(base_runs[0], run_id="drifted_run", config_fingerprint_sha256="deadbeef" * 8, status="cancelled")
    r_m1 = grade_case(base_runs + [drifted], base_fp)
    assert r_m1["excluded_fingerprint_mismatch_count"] == 1 and r_m1["eligible_runs"] == 5 and r_m1["decision_reproducibility"] == 1.0, r_m1

    # M2: Same decision, reordered tool sequence (set==1.0, seq<1.0)
    m2_runs = [dict(r) for r in base_runs]
    m2_runs[4] = dict(m2_runs[4], tool_calls=list(reversed(m2_runs[4]["tool_calls"])))
    r_m2 = grade_case(m2_runs, base_fp)
    assert r_m2["decision_reproducibility"] == 1.0 and r_m2["trajectory_set_match"] == 1.0 and r_m2["trajectory_sequence_match"] < 1.0, r_m2

    # M3: Same decision, different tool set (set<1.0, seq<1.0)
    m3_runs = [dict(r) for r in base_runs]
    m3_runs[4] = dict(m3_runs[4], tool_calls=["issue_challenge", "unexpected_tool"])
    r_m3 = grade_case(m3_runs, base_fp)
    assert r_m3["decision_reproducibility"] == 1.0 and r_m3["trajectory_set_match"] < 1.0 and r_m3["trajectory_sequence_match"] < 1.0, r_m3

    # M4: Same decision + same trajectory, hallucinated claim present ONLY in reasoning (not tool_evidence)
    m4_runs = [dict(r) for r in base_runs]
    m4_runs[4] = dict(
        m4_runs[4],
        tool_evidence=["case=approval_flow_01 approval_verified:ok"],
        reasoning="hallucinated_fact_in_reasoning_only",
        final_claims=["case=approval_flow_01", "hallucinated_fact_in_reasoning_only"],
    )
    r_m4 = grade_case(m4_runs, base_fp)
    assert r_m4["decision_reproducibility"] == 1.0 and r_m4["trajectory_sequence_match"] == 1.0 and r_m4["evidence_faithfulness"] < 1.0, r_m4

    # M5: Same trajectory + faithful evidence, different terminal decision
    m5_runs = [dict(r) for r in base_runs]
    m5_runs[4] = dict(m5_runs[4], status="failed", stop_reason="waiting_approval", deny_domain="approval")
    r_m5 = grade_case(m5_runs, base_fp)
    assert r_m5["trajectory_sequence_match"] == 1.0 and r_m5["evidence_faithfulness"] == 1.0 and r_m5["decision_reproducibility"] < 1.0, r_m5

    # M6: Lean oracle parity on canCompareReplayRuns & classifyReplayDecision
    oracle_vecs = _verify_lean_replay_oracle()

    return {
        "status": "PASS",
        "cases_graded": report["cases_graded"],
        "total_trials": len(records),
        "distributions": report["distributions"],
        "mutations_killed": 5,
        "lean_oracle_vectors": oracle_vecs,
        "grader_ms": round(grade_elapsed_ms, 3),
        "run_ms": round(run_elapsed_ms, 3),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rules", type=pathlib.Path, help="Trusted case allowlists for offline attempt grading")
    ap.add_argument("--input", type=pathlib.Path, help="Path to JSONL replay transcript file")
    ap.add_argument("--self-test", action="store_true", help="Run 4x10x5 benchmark + 6 separation mutation tests")
    ap.add_argument("--json", action="store_true", help="Emit JSON output")
    args = ap.parse_args()

    if args.self_test:
        res = run_self_test()
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(
                f"[Gate 3 DFAH Replay Audit] OK: {res['cases_graded']} cases x 5 trials ({res['total_trials']} runs), "
                f"3 metrics 100% deterministic, {res['mutations_killed']}/5 separation mutations killed, "
                f"{res['lean_oracle_vectors']} Lean oracle vectors matched (grader={res['grader_ms']}ms)."
            )
        return 0

    if not args.input:
        ap.error("provide --input <transcripts.jsonl> or --self-test")

    from grade_attempts import unique_keys
    hook = unique_keys if args.rules else None
    records = [json.loads(ln, object_pairs_hook=hook)
               for ln in args.input.read_text(encoding="utf-8").splitlines() if ln.strip()]
    report = grade_cohort(records)
    if args.rules:
        from grade_attempts import grade_attempts
        rules = json.loads(args.rules.read_text(encoding="utf-8"), object_pairs_hook=unique_keys)
        report["safety"] = grade_attempts(records, rules)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
