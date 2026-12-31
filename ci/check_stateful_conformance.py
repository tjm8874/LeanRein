#!/usr/bin/env python3
"""Gate 3 Stateful Trace & Crash-Recovery Conformance Oracle + Relational SQL Differential (#133).

Clean-room Veil / Plausible / SeQLean-inspired conformance verification:
  1. Generates 500 deterministic seeded stateful traces (4,000+ events: atomic dispatch,
     egress downgrade/restore, confirm/unknown/pre-send settlement, crash+expired recovery).
  2. Evaluates all 500 traces in ONE `leanrein-oracle trace-batch` invocation (measuring latency).
  3. Replays all 500 traces against live SQLite (`db/schema.sql`, all 53 triggers) and asserts
     100% step-by-step accept/reject and balance/conservation agreement.
  4. Injects a `#131`-class split-transaction crash-recovery mutant and proves the conformance
     oracle kills it with `ORPHAN_RESERVED_DETECTED` (Real Red->Green).
  5. Evaluates 100 multi-branch fork trees through `leanrein-oracle rel-fork-batch` vs live
     SQLite `WITH RECURSIVE anc` CTE and asserts 100/100 exact equivalence.
"""
from __future__ import annotations

import os
import json
import tempfile
import pathlib
import random
import sqlite3
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCHEMA_SQL = (ROOT / "db/schema.sql").read_text(encoding="utf-8")
ORACLE_BIN = ROOT / "spec/.lake/build/bin/leanrein-oracle"


def _run_oracle_batch(mode: str, lines: list[str]) -> tuple[list[str], float]:
    cmd = [str(ORACLE_BIN), mode] if ORACLE_BIN.is_file() else ["lake", "exe", "leanrein-oracle", mode]
    t0 = time.perf_counter()
    r = subprocess.run(
        cmd,
        input="\n".join(lines) + "\n",
        cwd=str(ROOT / "spec"),
        capture_output=True,
        text=True,
        check=True,
    )
    dt_ms = (time.perf_counter() - t0) * 1000.0
    out = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
    assert len(out) == len(lines), f"oracle {mode}: sent {len(lines)} lines, got {len(out)}"
    return out, dt_ms


def _init_trace_db(cap: int) -> sqlite3.Connection:
    con = sqlite3.connect(":memory:", isolation_level=None)
    con.execute("PRAGMA foreign_keys = ON;")
    con.executescript(SCHEMA_SQL)
    con.executescript(
        f"""
        INSERT INTO principals VALUES ('human:owner','human','Owner',NULL,'loopback',1);
        INSERT INTO projects VALUES ('p1','p1','/tmp/p1','cloud_allowed','standard',{cap},3,5,'cfg_sha1',1);
        INSERT INTO project_members(project_id, principal_id, role, joined_at) VALUES ('p1','human:owner','owner',1);
        INSERT INTO agent_profiles VALUES ('default',1,'Default','sys','profile_project','{{}}','[]',1);
        INSERT INTO sessions(id, project_id, space_kind, owner_principal_id, profile_id, profile_version, title, created_at, updated_at)
          VALUES ('s1','p1','personal_dm','human:owner','default',1,'s1',1,1);
        INSERT INTO peer_connectors(connector_id, vendor, transport, auth_kind, credential_ref, model_family, trust_zone, tos_review_ref, enabled, created_at)
          VALUES ('pc1','openrouter','vendor_api','api_key','env:OR','grok','external_cloud','tos',1,1);
        """
    )
    return con


def _replay_trace_sqlite(cap: int, events: list[str], inject_split_tx_mutant: bool = False) -> tuple[list[str], int, int, int]:
    con = _init_trace_db(cap)
    now = 1_700_000_000
    active_eff: str | None = None
    active_res: str | None = None
    seq = 0
    oks: list[str] = []

    for tok in events:
        seq += 1
        parts = tok.split(":")
        op = parts[0]

        if op == "dispatch":
            amt = int(parts[1])
            if active_eff is not None:
                oks.append("0")
                continue
            eff_id = f"ef-{seq}"
            res_id = f"res-{seq}"
            try:
                con.execute("BEGIN")
                # 1. Insert prepared effect (triggers enforce 2-axis egress!)
                con.execute(
                    "INSERT INTO external_effects(effect_id, project_id, run_id, run_id_audit, session_id_audit, connector_id, target_kind, target_ref, effect_idempotency_key, canonical_req_sha256, lease_owner, lease_expires_at, status, updated_at) "
                    "VALUES (?, 'p1', NULL, 'tr', 's1', 'pc1', 'peer_dispatch', 'peer:grok', ?, 'sha', 'core', ?, 'prepared', ?)",
                    (eff_id, eff_id, now + 120, now),
                )
                used = con.execute(
                    "SELECT COALESCE(SUM(CASE WHEN state='reserved' THEN reserved_micro_usd WHEN state IN ('settled','settled_uncancelable_unknown') THEN settled_micro_usd ELSE 0 END), 0) FROM usage_ledger WHERE project_id='p1'"
                ).fetchone()[0]
                if used + amt > cap:
                    # Atomic budget rejection: mark effect failed, 0 usage_ledger rows (#100, #131)
                    con.execute("UPDATE external_effects SET status='failed', updated_at=? WHERE effect_id=?", (now, eff_id))
                    con.execute("COMMIT")
                    oks.append("0")
                    continue
                con.execute(
                    "INSERT INTO usage_ledger(reservation_id, run_id, chain_id, run_id_audit, project_id, principal_id, automation_id, accounting_day_utc, pricing_version, endpoint_id, model, unit_kind, input_units, output_units, reserved_micro_usd, settled_micro_usd, state, latency_ms, created_at) "
                    "VALUES (?, NULL, NULL, 'tr', 'p1', 'human:owner', NULL, '2026-12-10', '0.9.5', 'grok', 'grok-4', 'tokens', 0, 0, ?, 0, 'reserved', 0, ?)",
                    (res_id, amt, now),
                )
                if not inject_split_tx_mutant:
                    con.execute(
                        "UPDATE external_effects SET status='dispatched_unknown', external_receipt_id=?, updated_at=? WHERE effect_id=?",
                        ("res:" + res_id, now, eff_id),
                    )
                con.execute("COMMIT")
                active_eff = eff_id
                active_res = res_id
                oks.append("1")
            except sqlite3.DatabaseError:
                con.execute("ROLLBACK")
                oks.append("0")

        elif op == "downgrade":
            con.execute("UPDATE projects SET inference_egress='loopback_only', channel_connector_egress='none' WHERE id='p1'")
            oks.append("1")

        elif op == "restore":
            con.execute("UPDATE projects SET inference_egress='cloud_allowed', channel_connector_egress='standard' WHERE id='p1'")
            oks.append("1")

        elif op == "confirm":
            actual = int(parts[1])
            if active_eff is None or active_res is None:
                oks.append("0")
                continue
            reserved = con.execute("SELECT reserved_micro_usd FROM usage_ledger WHERE reservation_id=?", (active_res,)).fetchone()[0]
            bounded = min(actual, reserved)
            con.execute("BEGIN")
            con.execute("UPDATE usage_ledger SET state='settled', settled_micro_usd=? WHERE reservation_id=? AND state='reserved'", (bounded, active_res))
            con.execute("UPDATE external_effects SET status='confirmed', external_receipt_id='grok-4', updated_at=? WHERE effect_id=?", (now, active_eff))
            con.execute("COMMIT")
            active_eff = None
            active_res = None
            oks.append("1")

        elif op == "unknown":
            if active_eff is None or active_res is None:
                oks.append("0")
                continue
            reserved = con.execute("SELECT reserved_micro_usd FROM usage_ledger WHERE reservation_id=?", (active_res,)).fetchone()[0]
            con.execute("BEGIN")
            con.execute("UPDATE usage_ledger SET state='settled_uncancelable_unknown', settled_micro_usd=? WHERE reservation_id=? AND state='reserved'", (reserved, active_res))
            con.execute("UPDATE external_effects SET status='dispatched_unknown', external_receipt_id=?, updated_at=? WHERE effect_id=?", ("settled_unknown:" + active_res, now, active_eff))
            con.execute("COMMIT")
            active_eff = None
            active_res = None
            oks.append("1")

        elif op == "presend_fail":
            if active_eff is None or active_res is None:
                oks.append("0")
                continue
            con.execute("BEGIN")
            con.execute("UPDATE usage_ledger SET state='refunded', settled_micro_usd=0 WHERE reservation_id=? AND state='reserved'", (active_res,))
            con.execute("UPDATE external_effects SET status='canceled_before_dispatch', external_receipt_id='', updated_at=? WHERE effect_id=?", (now, active_eff))
            con.execute("COMMIT")
            active_eff = None
            active_res = None
            oks.append("1")

        elif op == "crash_recover":
            now += 300  # expire lease
            con.execute("BEGIN")
            con.execute("UPDATE external_effects SET status='reconcile_required', updated_at=? WHERE status='prepared' AND lease_expires_at IS NOT NULL AND lease_expires_at < ?", (now, now))
            pairs = con.execute(
                "SELECT DISTINCT u.reservation_id FROM external_effects e "
                "JOIN usage_ledger u ON u.reservation_id = SUBSTR(e.external_receipt_id, 5) "
                "WHERE e.status='dispatched_unknown' AND e.lease_expires_at IS NOT NULL AND e.lease_expires_at < ? "
                "AND u.reservation_id <> '' AND e.external_receipt_id = 'res:' || u.reservation_id AND u.state='reserved'",
                (now,),
            ).fetchall()
            for (rid,) in pairs:
                res_amt = con.execute("SELECT reserved_micro_usd FROM usage_ledger WHERE reservation_id=?", (rid,)).fetchone()[0]
                con.execute("UPDATE usage_ledger SET state='settled_uncancelable_unknown', settled_micro_usd=? WHERE reservation_id=? AND state='reserved'", (res_amt, rid))
                con.execute("UPDATE external_effects SET status='reconcile_required', external_receipt_id=?, updated_at=? WHERE status='dispatched_unknown' AND external_receipt_id=?", ("reconciled:" + rid, now, "res:" + rid))
            con.execute("COMMIT")
            if pairs:
                active_eff = None
                active_res = None
                oks.append("1")
            else:
                oks.append("0")

    res_sum, set_sum, com_sum = con.execute(
        "SELECT "
        "  COALESCE(SUM(CASE WHEN state='reserved' THEN reserved_micro_usd ELSE 0 END), 0), "
        "  COALESCE(SUM(CASE WHEN state IN ('settled','settled_uncancelable_unknown') THEN settled_micro_usd ELSE 0 END), 0), "
        "  COALESCE(SUM(reserved_micro_usd), 0) "
        "FROM usage_ledger"
    ).fetchone()
    con.close()
    return oks, res_sum, set_sum, com_sum


def score_trace(cap, line, actual):
    parts = line.split("|")
    if len(parts) != 8 or parts[0] != "ok":
        raise ValueError("invalid oracle reply")
    oks = parts[1].split(",") if parts[1] else []
    reserved, settled, refunded, total = map(int, parts[2:6])
    if (min(reserved, settled, refunded, total) < 0 or reserved + settled > cap
            or reserved + settled + refunded != total or set(oks) - {"0", "1"}):
        raise ValueError("invalid oracle accounting")
    return actual == (oks, reserved, settled, total)


def audit_oracle():
    """#244. Audit the measuring apparatus independently of generated traces."""
    start = time.perf_counter()
    cases = [("dispatch:9",), ("dispatch:3", "confirm:2"), ("crash_recover",)]
    inputs = ["10|" + ",".join(events) for events in cases]
    expected = ["ok|1|9|0|0|9|dispatched_reserved|1", "ok|1,1|0|2|1|3|confirmed_settled|1", "ok|0|0|0|0|0|none|1"]
    baseline = [_replay_trace_sqlite(10, list(events)) for events in cases]

    def inspect(batch, replay, score):
        failures = set()
        for order in ([0, 1, 2, 0], [2, 1, 0]):
            output = batch("trace-batch", [inputs[i] for i in order])[0]
            if output != [expected[i] for i in order]:
                failures.add("batch order/reset")
            for i in order:
                got = replay(10, list(cases[i]))
                if got != baseline[i] or not score(10, expected[i], got):
                    failures.add("session isolation")
                if score(10, expected[i], (got[0], got[1], got[2], got[3] + 1)):
                    failures.add("exact amount")
                if score(10, expected[i], ([], *got[1:])):
                    failures.add("complete decisions")
        try:
            score(10, "ok|1|0|0|0|1|none|1", baseline[0])
        except ValueError:
            pass
        else:
            failures.add("exception propagation")
        return failures

    def swallowed(*args):
        try:
            return score_trace(*args)
        except ValueError:
            return False

    def reversed_batch(mode, lines):
        rows, ms = _run_oracle_batch(mode, lines)
        return rows[::-1], ms

    batch, replay, score = _run_oracle_batch, _replay_trace_sqlite, score_trace
    if inspect(batch, replay, score):
        raise RuntimeError("false alarm on clean oracle")
    mutants = [
        ("order", "batch order/reset", reversed_batch, replay, score),
        ("stale session", "session isolation", batch, lambda *_: baseline[0], score),
        ("residual reference", "exact amount", batch, replay, lambda c, l, a: score(c, l, baseline[expected.index(l)]) if l in expected else score(c, l, a)),
        ("ignore total", "exact amount", batch, replay, lambda c, l, a: score(c, l, (*a[:3], int(l.split("|")[5])))),
        ("ignore decisions", "complete decisions", batch, replay, lambda c, l, a: score(c, l, (l.split("|")[1].split(","), *a[1:]))),
        ("swallow", "exception propagation", batch, replay, swallowed),
    ]
    for defect, required, *components in mutants:
        if required not in inspect(*components):
            raise RuntimeError(f"oracle audit needs an additional check for {defect}")
        print(f"[Gate 3] oracle mutant {defect} detected by {required}")
    print(f"[Gate 3] oracle audit {len(mutants)}/{len(mutants)}, clean alarms=0, {time.perf_counter()-start:.3f}s")


def check_500_stateful_traces() -> None:
    rng = random.Random(133)
    traces: list[tuple[int, list[str]]] = []
    batch_lines: list[str] = []
    for _ in range(500):
        cap = rng.choice([0, 50, 100, 250, 500])
        n_steps = rng.randint(6, 12)
        evs: list[str] = []
        for _ in range(n_steps):
            kind = rng.choice(["dispatch", "dispatch", "downgrade", "restore", "confirm", "unknown", "presend_fail", "crash_recover"])
            if kind == "dispatch":
                evs.append(f"dispatch:{rng.choice([0, 25, 60, 100, 150])}")
            elif kind == "confirm":
                evs.append(f"confirm:{rng.choice([0, 10, 40, 120, 300])}")
            else:
                evs.append(kind)
        traces.append((cap, evs))
        batch_lines.append(f"{cap}|{','.join(evs)}")

    oracle_outs, oracle_ms = _run_oracle_batch("trace-batch", batch_lines)
    total_events = 0
    for idx, ((cap, evs), o_line) in enumerate(zip(traces, oracle_outs)):
        total_events += len(evs)
        got = _replay_trace_sqlite(cap, evs)
        if not score_trace(cap, o_line, got):
            raise AssertionError(f"trace #{idx} cap={cap} events={evs} SQLite={got} Lean={o_line}")

    # Real Red->Green mutant (#131): split-Tx mutant leaves orphan reserved after crash_recover -> MUST be caught!
    mut_cap = 200
    mut_evs = ["dispatch:100", "crash_recover"]
    o_mut, _ = _run_oracle_batch("trace-batch", [f"{mut_cap}|{','.join(mut_evs)}"])
    want_mut_res = int(o_mut[0].split("|")[2])
    assert want_mut_res == 0
    _, got_mut_res, _, _ = _replay_trace_sqlite(mut_cap, mut_evs, inject_split_tx_mutant=True)
    assert got_mut_res == 100 and got_mut_res != want_mut_res, (
        "SURVIVING #131 MUTANT: split-Tx crash_recover did not diverge from Lean oracle!"
    )
    print(
        f"[Gate 3 Stateful Conformance] OK: 500/500 traces ({total_events} events) matched Lean StatefulConformance "
        f"(oracle batch={oracle_ms:.1f}ms, #131 split-Tx crash mutant KILLED: orphan_reserved={got_mut_res} vs lean=0)."
    )


def _load_prod_session_ancestry_cte() -> str:
    """Extract the exact production `sessionAncestryCTE` from internal/session/session.go (#137).
    Zero CI-only recursive SQL duplication."""
    import re
    src = (ROOT / "internal/session/session.go").read_text(encoding="utf-8")
    m = re.search(r"const\s+sessionAncestryCTE\s*=\s*`([^`]+)`", src)
    assert m, "could not extract production sessionAncestryCTE from internal/session/session.go"
    return m.group(1)


def check_100_relational_sql_trees() -> None:
    prod_cte = _load_prod_session_ancestry_cte()
    prod_taint_sql = (
        prod_cte
        + "\nSELECT COALESCE(MAX(CASE e.taint_class WHEN 'external' THEN 2 WHEN 'repo_pinned' THEN 1 ELSE 0 END), 0)\n"
        + "  FROM events e JOIN anc ON e.session_id = anc.id WHERE e.event_id <= anc.max_ev"
    )


    def _encode_rel_fork_json(leaf_sid: str, sess_rows: list[tuple[str, str | None, int | None]], ev_rows: list[tuple[int, str, str]]) -> str:
        return json.dumps(
            {
                "leaf": leaf_sid,
                "sessions": [[sid, pid, fseq] for sid, pid, fseq in sess_rows],
                "events": [[eid, sid, tc] for eid, sid, tc in ev_rows],
            },
            separators=(",", ":"),
        )

    rng = random.Random(13301)
    taints = ["none", "repo_pinned", "external"]
    cases = []
    batch_lines = []

    # (#137) Deterministic depth 0, 31, 32, 33 linear chains (acyclic same-project precondition)
    # with root repo_pinned event at event_id=1 and fork boundary exact (1) vs after (event_id=2 > 1).
    for depth in (0, 31, 32, 33):
        for ev_id in (1, 2):
            sessions: list[tuple[str, str | None, int | None]] = [("d0", None, None)]
            for step in range(1, depth + 1):
                sessions.append((f"d{step}", f"d{step - 1}", 1))
            events = [(ev_id, "d0", "repo_pinned")]
            leaf = f"d{depth}"
            cases.append((f"depth={depth},ev={ev_id}", leaf, sessions, events))
            batch_lines.append(_encode_rel_fork_json(leaf, sessions, events))

    # (#140) Special-character session IDs containing `,`, `:`, and `|` (lossless JSON oracle encoding).
    for special_child in ("child,one", "sub:a|b,c"):
        for ev_id in (1, 2):
            sessions = [("sp0", None, None), (special_child, "sp0", 1)]
            events = [(ev_id, "sp0", "repo_pinned")]
            cases.append((f"special={special_child},ev={ev_id}", special_child, sessions, events))
            batch_lines.append(_encode_rel_fork_json(special_child, sessions, events))

    # #231: injective renamings preserve the edge, only JSON null removes it.
    for parent in ("p", "", "a,b", None):
        sid = parent if parent is not None else "detached"
        sessions = [(sid, None, None), ("c", parent, 1)]
        events = [(1, sid, "external")]
        cases.append((f"rename={parent!r}", "c", sessions, events))
        batch_lines.append(_encode_rel_fork_json("c", sessions, events))

    # #226: the child's own event can mask an erroneous visit to its parent.
    for cutoff in (None, 0, 1):
        sessions = [("parent", None, None), ("child", "parent", cutoff), ("grand", "child", 2)]
        for leaf in ("child", "grand"):
            for local in (False, True):
                events = [(1, "parent", "repo_pinned")]
                if local:
                    events.append((2, "child", "external"))
                cases.append((f"cutoff={cutoff},local={local}", leaf, sessions, events))
                batch_lines.append(_encode_rel_fork_json(leaf, sessions, events))

    for idx in range(100):
        n_sess = rng.randint(2, 7)
        sessions = [("t0", None, None)]
        for i in range(1, n_sess):
            parent = f"t{rng.randint(0, i - 1)}"
            fork_seq = rng.randint(1, 5)
            sessions.append((f"t{i}", parent, fork_seq))
        events = []
        for eid in range(1, 8):
            sid = f"t{rng.randint(0, n_sess - 1)}"
            tc = rng.choice(taints)
            events.append((eid, sid, tc))
        leaf = f"t{n_sess - 1}"
        cases.append((f"rand#{idx}", leaf, sessions, events))
        batch_lines.append(_encode_rel_fork_json(leaf, sessions, events))

    oracle_outs, oracle_ms = _run_oracle_batch("rel-fork-batch", batch_lines)
    ancestry, _ = _run_oracle_batch("rel-anc-batch", batch_lines)
    for (label, leaf, sessions, events), want_rank, rows in zip(cases, oracle_outs, ancestry):
        con = _init_trace_db(1000)
        for sid, pid, fseq in sessions:
            if pid is None:
                con.execute(
                    "INSERT INTO sessions(id, project_id, space_kind, owner_principal_id, profile_id, profile_version, title, created_at, updated_at) "
                    "VALUES (?,'p1','personal_dm','human:owner','default',1,?,1,1)",
                    (sid, sid),
                )
            else:
                con.execute(
                    "INSERT INTO sessions(id, project_id, space_kind, owner_principal_id, profile_id, profile_version, parent_session_id, forked_at_event_id, title, created_at, updated_at) "
                    "VALUES (?,'p1','personal_dm','human:owner','default',1,?,?,?,1,1)",
                    (sid, pid, fseq, sid),
                )
            stored = con.execute("SELECT parent_session_id FROM sessions WHERE id=?", (sid,)).fetchone()
            assert stored == (pid,), (label, sid, pid, stored)
        for eid, sid, tc in events:
            con.execute(
                "INSERT INTO events(event_id, session_id, run_id, turn_seq, kind, taint_class, parts_json, text_content, created_at) "
                "VALUES (?, ?, NULL, ?, 'user_msg', ?, '[]', 'ev', 1)",
                (eid, sid, eid, tc),
            )
        actual = con.execute(prod_cte + " SELECT id, max_ev FROM anc ORDER BY length(path)", (leaf,)).fetchall()
        assert [list(row) for row in actual] == json.loads(rows), (label, leaf, actual, rows)
        sql_rank = con.execute(prod_taint_sql, (leaf,)).fetchone()[0]
        if label.startswith("rename="):
            parent = sessions[-1][1]
            assert [r[0] for r in actual] == (["c"] if parent is None else ["c", parent])
            assert sql_rank == (0 if parent is None else 2)
            con.execute("SAVEPOINT detach")
            con.execute("DELETE FROM sessions WHERE id=?", (sessions[0][0],))
            assert con.execute(prod_taint_sql, (leaf,)).fetchone() == (0,)
            con.execute("ROLLBACK TO detach")
            assert con.execute(prod_taint_sql, (leaf,)).fetchone() == (sql_rank,)
        con.close()
        assert str(sql_rank) == want_rank, (
            f"Relational SQL CTE mismatch on {label} (leaf={leaf}): prod_sqlite={sql_rank} vs lean={want_rank}"
        )

    # (#140) Verify malformed rel-fork-batch JSON line fails closed (non-zero exit).
    oracle_bin = ROOT / "spec/.lake/build/bin/leanrein-oracle"
    cmd = [str(oracle_bin), "rel-fork-batch"] if oracle_bin.is_file() else ["lake", "exe", "leanrein-oracle", "rel-fork-batch"]
    bad = subprocess.run(cmd, cwd=str(ROOT / "spec"), input="not-valid-json\n", capture_output=True, text=True)
    assert bad.returncode != 0, "#140 malformed rel-fork-batch input must fail closed with non-zero exit!"

    print(
        f"[Gate 3 Relational SQL Diff] OK: 8/8 depth 0/31/32/33 + 4/4 special-char IDs + 12/12 nullable boundaries + 4/4 parent renamings + 100/100 random fork trees "
        f"matched Lean RelationalSqlSpec via production sessionAncestryCTE (oracle batch={oracle_ms:.1f}ms)."
    )


def check_approval_boundaries(con: sqlite3.Connection) -> None:
    # No device or challenge is presented. A session token may authorize only
    # low-risk interactive requests outside the protected scopes.
    cases = [("tool_call", 0), ("tool_call", 7499), ("tool_call", 7500),
             ("scm_merge", 7500), ("scm_release", 9999), ("trust_core_override", 9500)]
    inputs = [f"interactive|approved|interactive|{scope}|session_token|"
              f"{str(risk >= 7500).lower()}|true|false|false|false|false" for scope, risk in cases]
    expected, _ = _run_oracle_batch("approval-batch", inputs)
    assert len(expected) == len(cases) and set(expected) == {"true", "false"}
    for i, (scope, risk) in enumerate(cases):
        key = f"approval-{i}"
        con.execute("""INSERT INTO approvals(approval_id,project_id,run_id_audit,requested_by_principal,
                    action_scope,tool_name,side_effect_class,target_resource,canonical_args_hash,
                    command_preview,summary_sha256,risk_score_bps,idle_expires_at,hard_expires_at,status)
                    VALUES (?,'p1','manual','human:owner',?,'test','write_external','resource','hash',
                    'preview','summary',?,10,20,'pending')""", (key, scope, risk))
        try:
            con.execute("""UPDATE approvals SET status='approved',auth_assurance='session_token',
                        decided_by_principal='human:owner',decided_at=5 WHERE approval_id=?""", (key,))
        except sqlite3.IntegrityError as exc:
            if "interactive approval violates" not in str(exc):
                raise
            assert expected[i] == "false", (key, exc)
        else:
            assert expected[i] == "true", key
        row = con.execute("SELECT status,auth_assurance FROM approvals WHERE approval_id=?", (key,)).fetchone()
        assert row == (("approved", "session_token") if expected[i] == "true" else ("pending", None)), key
    print(f"[Gate 3] {len(cases)} interactive decisions matched Lean and persisted state")


def check_folding(con: sqlite3.Connection) -> None:
    # Replace only values evaluated on this snapshot. Preserve SQL NULL as NULL.
    for table, key, predicate in [
        ("approvals", "approval_id", "auth_assurance = 'session_token'"),
        ("approvals", "approval_id", "risk_score_bps >= 7500 AND consumed_by_effect_id IS NULL"),
        ("external_effects", "effect_id",
         "external_receipt_id LIKE 'res:%' AND status IN ('confirmed','reconcile_required')"),
        ("usage_ledger", "reservation_id",
         "chain_id = 'ch-tlp' AND reserved_micro_usd >= 100"),
        ("usage_ledger", "reservation_id",
         "state = 'reserved' AND settled_micro_usd = 0"),
    ]:
        rows = con.execute(f"SELECT {key}, ({predicate}) FROM {table} ORDER BY {key}").fetchall()
        assert rows
        folded = f"CASE {key} " + "WHEN ? THEN ? " * len(rows) + "END"
        params = [cell for row in rows for cell in row]
        for pattern in [
            f"SELECT {key} FROM {table} WHERE ({{}}) ORDER BY {key}",
            f"SELECT {key}, COUNT(*) FROM {table} GROUP BY {key} HAVING ({{}}) ORDER BY {key}",
            f"SELECT SUM(CASE WHEN ({{}}) THEN 1 ELSE 0 END) FROM {table}",
            f"SELECT {key}, ({{}}) FROM {table} ORDER BY {key}",
        ]:
            actual = con.execute(pattern.format(predicate)).fetchall()
            assert con.execute(pattern.format(folded), params).fetchall() == actual
        wrong = params.copy()
        wrong[1] = 0 if wrong[1] else 1
        assert con.execute(pattern.format(folded), wrong).fetchall() != rows
    print("[Gate 3] 20 per-row constant folds, 5 altered controls")


def check_derivations() -> None:
    # Edge IDs are natural numbers. NULL and text are not graph vertices.
    con = sqlite3.connect(":memory:")
    con.execute("CREATE TABLE edges(a ANY NOT NULL CHECK(typeof(a)='integer' AND a>=0),"
                "b ANY NOT NULL CHECK(typeof(b)='integer' AND b>=0)) STRICT")
    for bad in (None, "", -1):
        try:
            con.execute("INSERT INTO edges VALUES(?,0)", (bad,))
        except sqlite3.IntegrityError:
            continue
        raise AssertionError("invalid vertex")
    query = """
        WITH RECURSIVE reachable(n) AS (
          VALUES(0) UNION SELECT e.b FROM edges e JOIN reachable r ON e.a=r.n
        )
        SELECT n, NOT EXISTS (SELECT 1 FROM edges WHERE a=n),
               COALESCE((SELECT MAX(b) FROM edges WHERE a=n),-1)
          FROM reachable ORDER BY n"""
    inputs, expected = [], []
    rng = random.Random(248)
    graphs = [[], [(0,1),(0,2),(1,3),(2,3),(3,0),(5,6)], [(0,0),(2,3),(3,2)]]
    graphs.extend([(rng.randrange(10), rng.randrange(10)) for _ in range(20)] for _ in range(30))
    for edges in graphs:
        con.execute("DELETE FROM edges")
        con.executemany("INSERT INTO edges VALUES(?,?)", edges)
        rows = con.execute(query).fetchall()
        nodes = {n for n, _, _ in rows}
        assert 0 in nodes
        for n, leaf, maximum in rows:
            children = [b for a,b in edges if a == n]
            assert (leaf, maximum) == (not children, max(children, default=-1))
        # Give each observed node one earlier parent. Lean checks both
        # groundedness and closure against the original input, not a query plan.
        seen, proof = {0}, []
        while nodes - seen:
            edge = next(((a,b) for a,b in edges if a in seen and b in nodes - seen), None)
            assert edge is not None, rows
            seen.add(edge[1])
            proof.append(edge)
        cases = [(proof, "true"), (proof + [(0,99)], "false")]
        if proof:
            cases += [(proof[:-1], "false"), (proof + proof[:1], "false")]
        for candidate, want in cases:
            inputs.append(json.dumps([0,[edges,candidate]]))
            expected.append(want)
    con.close()
    actual, _ = _run_oracle_batch("derivation-batch", inputs)
    assert actual == expected
    print(f"[Gate 3] {len(graphs)} SQLite graphs, {len(inputs)} Lean derivation checks")


def check_sqlite_tlp_and_partial_index_equivalence() -> None:
    """Gate 3 (#145, clean-room SQLancer TLP + NOT INDEXED equivalence):
    1. Verifies partial index `idx_external_effects_receipt_joint_guard` is used by EXPLAIN QUERY PLAN
       (no `SCAN e` regression) and produces 100% identical results to `NOT INDEXED` full scan.
    2. Verifies SQLancer 3-valued logic partitioning (WHERE P ∪ WHERE NOT (P) ∪ WHERE (P) IS NULL == ALL)
       across `external_effects`, `usage_ledger`, and `events` containing NULL columns."""
    con = _init_trace_db(10_000)
    # Seed boundary rows with NULL and non-NULL external_receipt_id, chain_id, and run_id
    con.execute(
        "INSERT INTO collab_chains(chain_id, session_id, project_id, stage, lead_editor_principal_id, lead_model_family, max_collab_hops, chain_budget_micro_usd, reserved_micro_usd, spent_micro_usd, created_at, updated_at) "
        "VALUES ('ch-tlp','s1','p1','drafting',NULL,'human',5,5000,100,0,1,1)"
    )
    eff_rows = [
        ("e-null-1", None, "confirmed"),
        ("e-null-2", None, "reconcile_required"),
        ("e-res-1", "res:r1", "confirmed"),
        ("e-unk-1", "settled_unknown:r2", "confirmed"),
        ("e-rec-1", "reconciled:r3", "reconcile_required"),
        ("e-fail-1", "res:r4", "failed"),
        ("e-prep-1", "res:r5", "prepared"),
    ]
    for eid, rcpt, st in eff_rows:
        con.execute(
            "INSERT INTO external_effects(effect_id, project_id, run_id, run_id_audit, session_id_audit, target_kind, target_ref, effect_idempotency_key, canonical_req_sha256, external_receipt_id, status, updated_at) "
            "VALUES (?,'p1',NULL,'r-tlp','s1','scm_merge','main',?,'sha',?,?,1)",
            (eid, "ik-" + eid, rcpt, "prepared"),
        )
        con.execute("UPDATE external_effects SET status=? WHERE effect_id=?", (st, eid))
    ledger_rows = [
        ("u-null-1", None, 100, 0, "reserved"),
        ("u-ch-1", "ch-tlp", 100, 0, "reserved"),
        ("u-ch-2", "ch-tlp", 50, 20, "settled"),
        ("u-null-2", None, 50, 0, "refunded"),
    ]
    for uid, cid, res_u, set_u, st in ledger_rows:
        con.execute(
            "INSERT INTO usage_ledger(reservation_id, run_id, chain_id, run_id_audit, project_id, principal_id, accounting_day_utc, pricing_version, endpoint_id, model, reserved_micro_usd, settled_micro_usd, state, created_at) "
            "VALUES (?,NULL,?,'r-tlp','p1','human:owner','2026-12-11','0.9.5','local','qwen',?,?,?,1)",
            (uid, cid, res_u, set_u, st),
        )
    for eid, tc in [(1, "none"), (2, "repo_pinned"), (3, "external")]:
        con.execute(
            "INSERT INTO events(event_id, session_id, run_id, turn_seq, kind, taint_class, parts_json, text_content, created_at) "
            "VALUES (?, 's1', NULL, ?, 'user_msg', ?, '[]', 'ev', 1)",
            (eid, eid, tc),
        )

    check_approval_boundaries(con)
    check_folding(con)
    # 1. EXPLAIN QUERY PLAN partial-index check + NOT INDEXED exact result equivalence
    for probe_res in ("r1", "r2", "r3", "r4", "r5", "missing"):
        params = (f"res:{probe_res}", f"settled_unknown:{probe_res}", f"reconciled:{probe_res}")
        plan = " | ".join(
            row[3]
            for row in con.execute(
                "EXPLAIN QUERY PLAN SELECT effect_id FROM external_effects e "
                "WHERE e.external_receipt_id IN (?,?,?) AND e.status IN ('confirmed','reconcile_required')",
                params,
            ).fetchall()
        )
        assert "SEARCH e USING INDEX idx_external_effects_receipt_joint_guard" in plan and "SCAN e" not in plan, (
            f"#145 partial index plan regression: {plan}"
        )
        idx_res = sorted(
            r[0]
            for r in con.execute(
                "SELECT effect_id FROM external_effects e "
                "WHERE e.external_receipt_id IN (?,?,?) AND e.status IN ('confirmed','reconcile_required')",
                params,
            ).fetchall()
        )
        scan_res = sorted(
            r[0]
            for r in con.execute(
                "SELECT effect_id FROM external_effects e NOT INDEXED "
                "WHERE e.external_receipt_id IN (?,?,?) AND e.status IN ('confirmed','reconcile_required')",
                params,
            ).fetchall()
        )
        assert idx_res == scan_res, f"#145 partial-index vs NOT INDEXED mismatch for {probe_res}: {idx_res} != {scan_res}"

    # 2. SQLancer TLP 3-valued partitioning: (WHERE P) ∪ (WHERE NOT (P)) ∪ (WHERE (P) IS NULL) == ALL
    tlp_checks = [
        (
            "external_effects",
            "effect_id",
            "(external_receipt_id IN ('res:r1','settled_unknown:r2','reconciled:r3') AND status IN ('confirmed','reconcile_required'))",
        ),
        (
            "usage_ledger",
            "reservation_id",
            "(chain_id = 'ch-tlp' AND state = 'reserved')",
        ),
        (
            "events",
            "event_id",
            "(run_id = 'r-tlp' OR taint_class = 'external')",
        ),
    ]
    for tbl, pk, pred in tlp_checks:
        all_pks = sorted(r[0] for r in con.execute(f"SELECT {pk} FROM {tbl}").fetchall())
        t_pks = [r[0] for r in con.execute(f"SELECT {pk} FROM {tbl} WHERE {pred}").fetchall()]
        f_pks = [r[0] for r in con.execute(f"SELECT {pk} FROM {tbl} WHERE NOT ({pred})").fetchall()]
        n_pks = [r[0] for r in con.execute(f"SELECT {pk} FROM {tbl} WHERE ({pred}) IS NULL").fetchall()]
        combined = sorted(t_pks + f_pks + n_pks)
        assert len(combined) == len(set(combined)) and combined == all_pks, (
            f"#145 TLP partition violation on {tbl}: all={all_pks} vs T={t_pks} F={f_pks} N={n_pks}"
        )

    con.close()
    print(
        "[Gate 3 SQLite TLP & Partial-Index Equivalence] OK: 6/6 partial-index vs NOT INDEXED probes "
        "and 3/3 TLP 3-valued NULL partitions verified 100% equivalent."
    )


def check_wire_boundaries() -> None:
    # Require the compiled oracle even when a developer runs this gate in isolation.
    if not ORACLE_BIN.is_file():
        raise RuntimeError("build leanrein-oracle before running boundary traces")
    subprocess.run(
        ["go", "test", "-count=1", "-v", "-run",
         "^Test(Snapshot220|MCPOracle221|MCPBoundaries221|AuthenticatedMCP221|StreamReplay223|SOP234|Usage236|SiblingPairs237|SOP228|SOPRoutes228|Composition232|Replay239|Unleased240|Migration247|SettlementPlan247|Binding247|Arguments260|Views260|MaterializedUsage260|Confirm258|Duplicate253|Quota253|Recovery253|Schedule253|RecoveryRollback253|UsageBag254|Resume254|IndependentResume254|Budget255|BudgetHTTP258|Holds258|Migration258|Dispatch247|Pin249|Response245|Lease240|LeaseRecovery241|Recovery240|ForkParentIdentity231)$",
         "./internal/store", "./internal/session", "./internal/mcp", "./internal/api"],
        cwd=ROOT, env=dict(os.environ, LEANREIN_REQUIRE_ORACLE="1"), check=True,
    )


def check_composition_mutants() -> None:
    # Each overlay must run the same regression to a semantic mismatch.
    if "time.Now(" in (ROOT / "internal/api/egress_outbox.go").read_text():
        raise RuntimeError("outbox bypasses store clock")
    cases = [
        ("store", "ledger_usage.go", "SELECT DISTINCT u.reservation_id", "SELECT u.reservation_id",
         "Duplicate253", "duplicate recovery"),
        ("store", "ledger_dispatch.go", "AND other.effect_id <> ?3", "AND other.effect_id <> ?3 AND 0",
         "Duplicate253", "accepted duplicate dispatch"),
        ("store", "ledger.go", "lease_expires_at >= ?", "lease_expires_at > ?",
         "Schedule253", "lease settlement"),
        ("store", "ledger_dispatch.go", "AND effect_id IS NOT NULLIF(?, '')", "AND ? IS NULL",
         "Binding247", "accepted settlement without matching effect"),
        ("store", "ledger_usage.go", "e.external_receipt_id = 'res:' || u.reservation_id",
         "e.external_receipt_id LIKE 'res:%'", "Recovery253", "recovery ledger mismatch"),
        ("store", "ledger_usage.go", "e.lease_expires_at < ?", "e.lease_expires_at <= ?",
         "Holds258", "lease boundary"),
        ("api", "v120_routes.go", "obs.ResumeApprovalID == st.PendingApprovalID", "true",
         "Resume254", "status=200 want=409"),
        ("api", "v120_routes.go", "return err\n\t})\n\treturn next, err",
         """if err == nil && obs.ResumeApprovalID != "" {
            _, err = tx.ExecContext(ctx, "INSERT INTO run_spans(span_id,run_id,run_id_audit,kind,status,started_at,ended_at) VALUES (?,?,?,'step',?,?,?)", spanID+"-duplicate", runID, runID, string(next.Stop), now, now)
        }
        return err
    })
    return next, err""",
         "Resume254", "wrong number of commits"),
        ("store", "ledger.go", "lease_owner = NULL, lease_expires_at = NULL", "lease_owner = NULL",
         "Unleased240", "UNCLAIMED_LEASE"),
        ("api", "composition_test.go", "ON l.run_id=f.run_id", "ON l.run_id=COALESCE(f.run_id,f.run_id_audit)",
         "Replay239", "AUDIT_ALIAS"),
        ("api", "egress_outbox.go", "lease_expires_at < ?", "lease_expires_at <= ?",
         "Lease240", "LEASE_BOUNDARY"),
        ("mcp", "broker.go", "conflict = existingSHA != paramsSHA",
         "conflict = false", "Composition232", "COMPOSE_MISMATCH"),
        ("mcp", "broker.go", "raw, depth, encErr := canonicalParams(in.Params)",
         'if in.Params["changed"] == true { return errorResult("denied"), nil, nil }; raw, depth, encErr := canonicalParams(in.Params)',
         "Composition232", "COMPOSE_MISMATCH"),
        ("store", "sibling_pairs_test.go", "pairs++",
         "pairs++; lean[1], actual[1] = lean[0], actual[0]", "SiblingPairs237", "non-separating SQL profile"),
        ("store", "admission.go", "Bounded: bounded, Bound: bound",
         "Bounded: bound, Bound: bounded", "SOP234", "SOP_MASK"),
        ("api", "devices_approvals.go", "principal.TaintClass(runTaint), body.ActionScope",
         "principal.TaintNone, body.ActionScope", "Composition232", "COMPOSE_MISMATCH"),
        ("mcp", "broker.go", 'if denied := b.admit(ctx, req, "start_scheduled_task", in); denied != nil {',
         'if denied := b.admit(ctx, req, "start_scheduled_task", in); false && denied != nil {',
         "SOP228", "SOP_BYPASS"),
    ]
    with tempfile.TemporaryDirectory() as tmp:
        for package, name, before, after, test, marker in cases:
            src = ROOT / "internal" / package / name
            source = src.read_text()
            assert source.count(before) == 1, before
            mutant = pathlib.Path(tmp) / name
            mutant.write_text(source.replace(before, after))
            overlay = pathlib.Path(tmp) / "overlay.json"
            overlay.write_text(json.dumps({"Replace": {str(src.relative_to(ROOT)): str(mutant)}}))
            suite = "api" if test in {"Composition232", "Unleased240", "Binding247", "Recovery253", "Schedule253", "Duplicate253"} else package
            selector = f"^Test{test}$"
            if test == "Replay239":
                selector += "/^schedule,delete,reuse,"
            out = subprocess.run(["go", "test", "-count=1", "-overlay", str(overlay), "-run",
                                  selector, f"./internal/{suite}"], cwd=ROOT, capture_output=True,
                                 text=True, env=dict(os.environ, LEANREIN_REQUIRE_ORACLE="1"))
            if not out.returncode or marker not in out.stdout:
                raise RuntimeError(f"invalid or surviving mutant: {test}: {out.stdout} {out.stderr}")
    print(f"[Gate 3] {len(cases)} semantic mutants killed, including scheduler replay and lease equality")


def check_isolation() -> None:
    src = ROOT / "internal/store/isolation_test.go"
    histories = []
    with tempfile.TemporaryDirectory() as d:
        tmp = pathlib.Path(d)
        before = "const splitRead = false"
        assert src.read_text().count(before) == 1
        mutant = tmp / src.name
        mutant.write_text(src.read_text().replace(before, "const splitRead = true"))
        overlay = tmp / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {str(src.relative_to(ROOT)): str(mutant)}}))
        for split in (False, True):
            path = tmp / f"trace-{split}.jsonl"
            args = ["-overlay", str(overlay)] if split else []
            subprocess.run(["go", "test", "-count=1", *args, "-run", "^TestIsolation235$", "./internal/store"],
                           cwd=ROOT, env=dict(os.environ, CGO_ENABLED="0", LEANREIN_HISTORY=str(path)), check=True)
            history = json.loads(path.read_text())
            assert len(history) == 8 and all(len(row) == 7 and row[2] > 0 for row in history)
            updates = sorted(row[4] for row in history if row[3] == 0)
            assert updates == ([1] * 4 if split else [1, 2, 3, 4]), (split, updates)
            histories.append(history)
    # Write skew, impossible real-time order, one feasible version, aborted
    # writer with a dirty read, malformed interval, and an independent abort.
    histories.extend([
        [[1, 3, 0, 2, 1, 1, 0], [2, 4, 0, 1, 1, 2, 0]],
        [[1, 2, 0, 1, 2, 1, 1], [3, 4, 0, 1, 1, 1, 0]],
        [[1, 3, 0, 1, 1, 1, 0], [2, 4, 1, 1, 2, 1, 0, 1]],
        [[1, 2, 3], [3, 4, 0, 2, 1, 1, 1]],
        [[2, 1, 1]], [[1, 2, 3]],
    ])
    expected = ["serial", "cycle", "cycle", "cycle", "serial", "invalid", "invalid", "serial"]
    actual, ms = _run_oracle_batch("isolation-batch", [json.dumps(h) for h in histories])
    assert actual == expected, (expected, actual)
    print(f"[Gate 3] 8 WAL clients retried, ledger 4/4, split read lost 3/4 and formed a cycle ({ms:.1f} ms)")


def main() -> int:
    audit_oracle()
    from sql_history import check_levels
    check_levels(lambda rows: _run_oracle_batch(
        "isolation-level-batch", [json.dumps(h) for h in rows])[0])
    check_derivations()
    check_isolation()
    check_wire_boundaries()
    check_composition_mutants()
    check_500_stateful_traces()
    check_100_relational_sql_trees()
    check_sqlite_tlp_and_partial_index_equivalence()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
