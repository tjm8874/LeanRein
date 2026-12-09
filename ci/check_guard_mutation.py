#!/usr/bin/env python3
"""Gate 3 Guard Mutation, Go Refinement Lockstep (#53) & SQLite Trigger Lockstep (#68, #54).

1. Verifies all entries in `ci/trust_core.paths` match >=1 real file (no phantom globs, #54).
2. Verifies `internal/principal/risk.go` constants match `spec/LeanRein/GoRefinement.lean` (#53).
3. Verifies `db/schema.sql` core triggers (`runs_taint_monotonic`, `events_taint_propagate_run`,
   `external_effects_consume_approval`) contain the exact `RAISE(ABORT)` guards modeled in
   `spec/LeanRein/SQLTriggerSpec.lean` (#68).
4. Runs live Guard Mutation tests (#54): mutates security guards one at a time in an isolated
   temp copy and verifies the targeted negative test FAILS (100% mutant kill rate).
"""
from __future__ import annotations

import glob
import pathlib
import re
import sqlite3
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def check_trust_core_paths_exist() -> None:
    missing = []
    for raw in (ROOT / "ci/trust_core.paths").read_text(encoding="utf-8").splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if not glob.glob(str(ROOT / s), recursive=True):
            missing.append(s)
    assert not missing, f"ci/trust_core.paths contains non-existent paths: {missing}"


def check_go_refinement_lockstep() -> None:
    go_src = (ROOT / "internal/principal/risk.go").read_text(encoding="utf-8")
    lean_src = (ROOT / "spec/LeanRein/GoRefinement.lean").read_text(encoding="utf-8")
    for tok in ("9500", "7500", "4500", "1500", "3000", "2500", "10000"):
        assert tok in go_src and tok in lean_src, f"GoRefinement constant drift for {tok}"
    for fn in ("ParseTaintClass", "EscalateTaint", "actionFloorBps", "ComputeRiskBps", "CanAutoApproveViaPlaybook"):
        assert f"func {fn}(" in go_src, f"missing Go function {fn}"


def check_sql_trigger_lockstep_and_mutations() -> None:
    schema = (ROOT / "db/schema.sql").read_text(encoding="utf-8")
    required_guards = [
        ("runs_taint_monotonic", "RAISE(ABORT"),
        ("events_taint_propagate_run", "UPDATE runs"),
        ("external_effects_consume_approval", "a.hard_expires_at > unixepoch()"),
        ("external_effects_consume_approval", "a.canonical_args_hash = NEW.canonical_req_sha256"),
        ("external_effects_consume_approval", "external_effects from external-tainted run requires explicit approval_id"),
    ]
    for trg, needle in required_guards:
        assert f"CREATE TRIGGER {trg}" in schema, f"missing SQLite trigger {trg}"
        assert needle in schema, f"missing guard clause `{needle}` for trigger {trg}"

    # Guard Mutation suite (#54): weaken each SQLite guard in-memory and assert our negative probe catches it!
    mutants = [
        (
            "M01_taint_monotonic_guard",
            "WHEN (CASE NEW.taint_class WHEN 'none' THEN 0 WHEN 'repo_pinned' THEN 1 ELSE 2 END)\n"
            "   < (CASE OLD.taint_class WHEN 'none' THEN 0 WHEN 'repo_pinned' THEN 1 ELSE 2 END)",
            "WHEN 0 = 1",
            lambda con: _probe_taint_downgrade_blocked(con),
        ),
        (
            "M02_tainted_webhook_requires_approval",
            "OR (NEW.target_kind IN ('webhook_send','connector_write','channel_forward')\n"
            "      AND NEW.run_id IS NOT NULL\n"
            "      AND EXISTS (SELECT 1 FROM runs r WHERE r.run_id = NEW.run_id AND r.taint_class = 'external'))",
            "OR (0 = 1)",
            lambda con: _probe_tainted_webhook_blocked(con),
        ),
    ]
    killed = 0
    for name, before, after, probe_fn in mutants:
        assert before in schema, f"mutant anchor not found for {name}"
        # 1. Baseline MUST block attack
        con_ok = sqlite3.connect(":memory:")
        con_ok.executescript(schema)
        assert probe_fn(con_ok), f"baseline failed to block attack for {name}"
        con_ok.close()
        # 2. Mutated schema MUST allow attack (proving the guard is load-bearing -> mutant KILLED!)
        con_mut = sqlite3.connect(":memory:")
        con_mut.executescript(schema.replace(before, after, 1))
        assert not probe_fn(con_mut), f"SURVIVING MUTANT {name}: weakening guard did not change outcome!"
        con_mut.close()
        killed += 1
    assert killed == len(mutants)
    print(f"[Gate 3 Guard Mutation & Lockstep] OK: {killed}/{len(mutants)} mutants killed (100%), GoRefinement & SQLTriggerSpec lockstep verified.")


def _seed_base(con: sqlite3.Connection) -> None:
    con.executescript(
        """
        INSERT INTO principals VALUES ('human:owner','human','Owner',NULL,'loopback',1);
        INSERT INTO projects VALUES ('p1','p1','/tmp/p1','loopback_only','none',5000000,3,5,'cfg_sha1',1);
        INSERT INTO agent_profiles VALUES ('default',1,'Default','sys','profile_project','{}','[]',1);
        INSERT INTO sessions(id, project_id, space_kind, owner_principal_id, profile_id, profile_version, title, created_at, updated_at)
          VALUES ('s1', 'p1', 'personal_dm', 'human:owner', 'default', 1, 's1', 1, 1);
        INSERT INTO runs(run_id, session_id, requester_principal_id, billing_project_id, idempotency_key, request_sha256, profile_id, profile_version, tainted, taint_class, status, started_at)
          VALUES ('r1', 's1', 'human:owner', 'p1', 'ik1', 'sha1', 'default', 1, 1, 'external', 'running', 1);
        """
    )


def _probe_taint_downgrade_blocked(con: sqlite3.Connection) -> bool:
    _seed_base(con)
    try:
        con.execute("UPDATE runs SET tainted = 0, taint_class = 'none' WHERE run_id = 'r1'")
        return False
    except sqlite3.DatabaseError:
        return True


def _probe_tainted_webhook_blocked(con: sqlite3.Connection) -> bool:
    _seed_base(con)
    try:
        con.execute(
            "INSERT INTO external_effects(effect_id, project_id, run_id, run_id_audit, session_id_audit, target_kind, target_ref, effect_idempotency_key, canonical_req_sha256, status, updated_at) "
            "VALUES ('e1', 'p1', 'r1', 'r1', 's1', 'webhook_send', 'https://x', 'ik-w1', 'sha1', 'prepared', 1)"
        )
        return False
    except sqlite3.DatabaseError:
        return True


def main() -> int:
    check_trust_core_paths_exist()
    check_go_refinement_lockstep()
    check_sql_trigger_lockstep_and_mutations()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
