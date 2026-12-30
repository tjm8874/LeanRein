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
    go_src = (
        (ROOT / "internal/principal/risk.go").read_text(encoding="utf-8")
        + "\n"
        + (ROOT / "internal/policy/constants_gen.go").read_text(encoding="utf-8")
    )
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
            "OR (NEW.target_kind IN ('channel_reply','channel_forward','voice_send','scm_issue','scm_push','scm_pr','peer_dispatch','connector_write','webhook_send')\n"
            "      AND EXISTS (SELECT 1 FROM runs r WHERE r.run_id IN (NEW.run_id, NEW.run_id_audit) AND r.taint_class = 'external'))",
            "OR (0 = 1)",
            lambda con: _probe_tainted_webhook_blocked(con),
        ),
        (
            "M03_usage_ledger_fsm_guard",
            "CREATE TRIGGER usage_ledger_state_fsm_guard\nBEFORE UPDATE OF state ON usage_ledger\nWHEN OLD.state != NEW.state",
            "CREATE TRIGGER usage_ledger_state_fsm_guard\nBEFORE UPDATE OF state ON usage_ledger\nWHEN 0 = 1 AND OLD.state != NEW.state",
            lambda con: _probe_usage_ledger_illegal_refund_blocked(con),
        ),
        (
            "M04_usage_ledger_joint_invariant_guard",
            "CREATE TRIGGER usage_ledger_joint_invariant_guard\nBEFORE UPDATE ON usage_ledger\nWHEN NEW.settled_micro_usd < 0",
            "CREATE TRIGGER usage_ledger_joint_invariant_guard\nBEFORE UPDATE ON usage_ledger\nWHEN 0 = 1 AND (NEW.settled_micro_usd < 0",
            lambda con: _probe_usage_ledger_overage_and_joint_refund_blocked(con),
        ),
        ("M05_disabled_peer", "c.enabled = 1 AND", "1 = 1 AND", _probe_disabled_peer),
        ("M06_peer_rebinding", "NEW.target_ref IS OLD.target_ref", "1 = 1", _probe_peer_rebinding),
        (
            "M07_approval_high_risk_bps",
            "(COALESCE(NEW.risk_score_bps, 0) >= 7500)",
            "(COALESCE(NEW.risk_score_bps, 0) >= 99999)",
            _probe_approval_high_risk_biometric_blocked,
        ),
        (
            "M08_approval_delegated_external_taint",
            "NOT (COALESCE((SELECT taint_class FROM runs WHERE run_id = NEW.run_id), '') = 'external')",
            "1 = 1",
            _probe_approval_delegated_external_taint_blocked,
        ),
        (
            "M09_paired_device_wearable_visual_diff",
            "NOT ((COALESCE(NEW.device_kind, '') = 'biometric_wearable' AND (COALESCE(NEW.visual_diff_capable, 0) = 1)))",
            "1 = 1",
            _probe_wearable_visual_diff_blocked,
        ),
        (
            "M10_owner_playbook_bio_cliff",
            "(COALESCE(NEW.max_risk_score_bps, 9000) < 2500)",
            "(COALESCE(NEW.max_risk_score_bps, 9000) < 9000)",
            _probe_playbook_bio_cliff_blocked,
        ),
        (
            "M11_merge_policy_owner_only",
            "CREATE TRIGGER merge_policy_owner_only_ins\nBEFORE INSERT ON merge_policies\nWHEN NOT (",
            "CREATE TRIGGER merge_policy_owner_only_ins\nBEFORE INSERT ON merge_policies\nWHEN 0 = 1 AND NOT (",
            _probe_merge_policy_non_owner_blocked,
        ),
        (
            "M12_space_member_worktree_isolation",
            "NOT ((COALESCE((SELECT trust_zone FROM principals WHERE principal_id = NEW.principal_id), '') = 'external_cloud' AND COALESCE(NEW.editor_mode, '') = 'workspace_worktree'))",
            "1 = 1",
            _probe_space_member_cloud_worktree_blocked,
        ),
        (
            "M13_space_member_two_axis_egress",
            "(COALESCE((SELECT inference_egress FROM projects WHERE id = NEW.project_id), '') = 'cloud_allowed' AND NOT (COALESCE((SELECT channel_connector_egress FROM projects WHERE id = NEW.project_id), '') = 'none'))",
            "(COALESCE((SELECT inference_egress FROM projects WHERE id = NEW.project_id), '') = 'cloud_allowed')",
            _probe_space_member_egress_channel_none_blocked,
        ),
    ]
    # #204. Each direction and receipt variant must independently matter.
    for name, anchor in [
        ("reconcile", "e.status IN ('confirmed', 'reconcile_required')"),
        ("unknown", "'settled_unknown:' || NEW.reservation_id"),
        ("reconciled", "'reconciled:' || NEW.reservation_id"),
        ("reverse", "WHEN EXISTS (SELECT 1 FROM usage_ledger u WHERE u.reservation_id = substr(NEW.external_receipt_id"),
    ]:
        replacement = (anchor.replace("'reconcile_required'", "'failed'") if name == "reconcile"
                       else anchor.replace("WHEN EXISTS", "WHEN 0 AND EXISTS") if name == "reverse"
                       else anchor.replace(":", "_disabled:"))
        mutants.append(("M04_" + name, anchor, replacement, _joint_matrix))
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
        mut_schema = schema.replace(before, after, 2 if name.startswith(("M07_", "M08_")) else 1)
        if name == "M04_usage_ledger_joint_invariant_guard":
            mut_schema = mut_schema.replace("AND e.status IN ('confirmed', 'reconcile_required'))", "AND e.status IN ('confirmed', 'reconcile_required')))", 1)

        con_mut.executescript(mut_schema)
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
        INSERT INTO project_members(project_id, principal_id, role, joined_at) VALUES ('p1','human:owner','owner',1);
        INSERT INTO agent_profiles VALUES ('default',1,'Default','sys','profile_project','{}','[]',1);
        INSERT INTO sessions(id, project_id, space_kind, owner_principal_id, profile_id, profile_version, title, created_at, updated_at)
          VALUES ('s1', 'p1', 'personal_dm', 'human:owner', 'default', 1, 's1', 1, 1);
        INSERT INTO runs(run_id, session_id, requester_principal_id, billing_project_id, idempotency_key, request_sha256, profile_id, profile_version, tainted, taint_class, status, started_at)
          VALUES ('r1', 's1', 'human:owner', 'p1', 'ik1', 'sha1', 'default', 1, 1, 'external', 'queued', 1);
        UPDATE runs SET status='running' WHERE run_id='r1';
        """
    )


def _seed_peer(con, enabled):
    _seed_base(con)
    con.execute("INSERT INTO peer_connectors VALUES ('pc','test','local','none_loopback','ref',NULL,NULL,NULL,'local','loopback','tos',1,1,?,1)", (enabled,))


_PEER_INSERT = ("INSERT INTO external_effects(effect_id, project_id, run_id_audit, session_id_audit, "
                "target_kind, connector_id, target_ref, effect_idempotency_key, canonical_req_sha256, status, updated_at) "
                "VALUES ('e1','p1','audit','s1','peer_dispatch','pc','ref','ik','sha','prepared',1)")


def _probe_disabled_peer(con):
    _seed_peer(con, 0)
    try:
        con.execute(_PEER_INSERT)
        return False
    except sqlite3.IntegrityError as exc:
        return "peer_dispatch" in str(exc)


def _probe_peer_rebinding(con):
    _seed_peer(con, 1)
    con.execute(_PEER_INSERT)
    con.execute("UPDATE external_effects SET status='dispatched_unknown'")
    try:
        con.execute("UPDATE external_effects SET target_ref='changed' WHERE effect_id='e1'")
        return False
    except sqlite3.IntegrityError as exc:
        return "peer_dispatch" in str(exc)


def _probe_approval_high_risk_biometric_blocked(con: sqlite3.Connection) -> bool:
    _seed_base(con)
    try:
        con.execute(
            "INSERT INTO approvals(approval_id, project_id, run_id, run_id_audit, requested_by_principal, required_role, action_scope, decision_mode, tool_name, side_effect_class, target_resource, canonical_args_hash, command_preview, summary_sha256, risk_score_bps, idle_expires_at, hard_expires_at, status, auth_assurance, decided_by_principal, decided_at) "
            "VALUES ('ap-m07', 'p1', 'r1', 'r1', 'human:owner', 'owner', 'tool_call', 'interactive', 't', 'write_external', 'res', 'h', 'p', 's', 7500, 9999999998, 9999999999, 'pending',NULL,NULL,NULL)"
        )
        con.execute("UPDATE approvals SET status='approved',auth_assurance='session_token',decided_by_principal='human:owner',decided_at=10 WHERE approval_id='ap-m07'")
        return False
    except sqlite3.IntegrityError:
        return True


def _probe_approval_delegated_external_taint_blocked(con: sqlite3.Connection) -> bool:
    _seed_base(con)
    con.execute(
        "INSERT INTO merge_policies(policy_id, project_id, path_globs_json, touches_trust_core, max_diff_lines, allowed_actions, required_gates_version, min_distinct_model_families, approved_by_principal, revoked, created_at, expires_at) "
        "VALUES ('mp-m08', 'p1', '[\"*\"]', 0, 300, 'merge_and_release', '1.0', 2, 'human:owner', 0, 1, 100000)"
    )
    try:
        con.execute(
            "INSERT INTO approvals(approval_id, project_id, run_id, run_id_audit, requested_by_principal, required_role, action_scope, decision_mode, merge_policy_id, tool_name, side_effect_class, target_resource, canonical_args_hash, command_preview, summary_sha256, risk_score_bps, idle_expires_at, hard_expires_at, status, auth_assurance, decided_by_principal, decided_at) "
            "VALUES ('ap-m08', 'p1', 'r1', 'r1', 'human:owner', 'owner', 'scm_release', 'delegated_policy', 'mp-m08', 'rel', 'write_external', 'tag:v1', 'h', 'p', 's', 8000, 9999999998, 9999999999, 'pending',NULL,NULL,NULL)"
        )
        con.execute("UPDATE approvals SET status='approved',auth_assurance='delegated_policy',decided_by_principal='human:owner',decided_at=10 WHERE approval_id='ap-m08'")
        return False
    except sqlite3.IntegrityError:
        return True


def _probe_wearable_visual_diff_blocked(con: sqlite3.Connection) -> bool:
    _seed_base(con)
    try:
        con.execute(
            "INSERT INTO paired_devices VALUES ('dev-m09','human:owner','biometric_wearable','Ring','pem',1,1,0,'active',1,NULL)"
        )
        return False
    except sqlite3.IntegrityError:
        return True


def _probe_playbook_bio_cliff_blocked(con: sqlite3.Connection) -> bool:
    _seed_base(con)
    try:
        con.execute(
            "INSERT INTO owner_playbooks VALUES ('pb-m10','p1','human:owner','go','{}',2500,0,1,1)"
        )
        return False
    except sqlite3.IntegrityError:
        return True


def _probe_merge_policy_non_owner_blocked(con: sqlite3.Connection) -> bool:
    _seed_base(con)
    con.execute("INSERT INTO principals VALUES ('human:admin','human','Admin',NULL,'loopback',1)")
    con.execute("INSERT INTO project_members(project_id, principal_id, role, joined_at) VALUES ('p1','human:admin','admin',1)")
    try:
        con.execute(
            "INSERT INTO merge_policies VALUES ('mp-m11','p1','[\"*\"]',0,300,'merge_only','1.0',2,'human:admin',0,1,1000)"
        )
        return False
    except sqlite3.IntegrityError:
        return True


def _probe_space_member_cloud_worktree_blocked(con: sqlite3.Connection) -> bool:
    _seed_base(con)
    con.execute("UPDATE projects SET inference_egress='cloud_allowed', channel_connector_egress='standard' WHERE id='p1'")
    con.execute("INSERT INTO peer_connectors(connector_id,vendor,transport,auth_kind,credential_ref,model_family,trust_zone,tos_review_ref,enabled,created_at) VALUES ('pc-m12','t','vendor_api','api_key','r','g','external_cloud','tos',1,1)")
    con.execute("INSERT INTO principals VALUES ('agent:m12','ai_peer','M12','pc-m12','external_cloud',1)")
    con.execute("INSERT INTO project_members(project_id,principal_id,role,joined_at) VALUES ('p1','agent:m12','member',1)")
    try:
        con.execute("INSERT INTO space_members VALUES ('s1','p1','agent:m12','lead_editor','workspace_worktree',1,1)")
        return False
    except sqlite3.IntegrityError:
        return True


def _probe_space_member_egress_channel_none_blocked(con: sqlite3.Connection) -> bool:
    _seed_base(con)
    con.execute("UPDATE projects SET inference_egress='cloud_allowed', channel_connector_egress='none' WHERE id='p1'")
    con.execute("INSERT INTO peer_connectors(connector_id,vendor,transport,auth_kind,credential_ref,model_family,trust_zone,tos_review_ref,enabled,created_at) VALUES ('pc-m13','t','vendor_api','api_key','r','g','external_cloud','tos',1,1)")
    con.execute("INSERT INTO principals VALUES ('agent:m13','ai_peer','M13','pc-m13','external_cloud',1)")
    con.execute("INSERT INTO project_members(project_id,principal_id,role,joined_at) VALUES ('p1','agent:m13','member',1)")
    try:
        con.execute("INSERT INTO space_members VALUES ('s1','p1','agent:m13','reviewer','none',1,1)")
        return False
    except sqlite3.IntegrityError:
        return True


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


def _probe_usage_ledger_illegal_refund_blocked(con: sqlite3.Connection) -> bool:
    _seed_base(con)
    # A zero-cost settlement isolates the FSM even with the immutable charge guard (#255).
    for charge in (500, 0):
        rid = f"res-m03-{charge}"
        con.execute(
            "INSERT INTO usage_ledger(reservation_id, run_id, run_id_audit, project_id, principal_id, accounting_day_utc, pricing_version, endpoint_id, model, reserved_micro_usd, settled_micro_usd, state, created_at) "
            "VALUES (?, 'r1', 'r1', 'p1', 'human:owner', '2026-12-10', '0.9.5', 'local', 'qwen', 1000, ?, 'settled', 1)",
            (rid, charge),
        )
        try:
            con.execute("UPDATE usage_ledger SET state = 'refunded', settled_micro_usd = 0 WHERE reservation_id = ?", (rid,))
            return False
        except sqlite3.IntegrityError as err:
            if charge == 0 and "illegal FSM transition" not in str(err):
                raise
    return True


def _joint_matrix(con):
    import json
    contract = json.loads((ROOT / "config/sql_schema_contract.leanrein.json").read_text())
    assert len(contract["joint_vectors"]) == 9
    _seed_peer(con, 1)
    con.execute(_PEER_INSERT)
    con.execute("UPDATE external_effects SET status='dispatched_unknown'")
    con.execute("INSERT INTO usage_ledger(reservation_id, run_id_audit, accounting_day_utc, pricing_version, endpoint_id, model, reserved_micro_usd, state, created_at) VALUES ('X','audit','2026-12-14','1','ep','m',1000,'reserved',1)")
    for prefix, status, allowed in contract["joint_vectors"]:
        writes = {
            "l": ("UPDATE external_effects SET external_receipt_id=?", (prefix+"X",)),
            "s": ("UPDATE external_effects SET status=?", (status,)),
            "r": ("UPDATE usage_ledger SET state='refunded'", ()),
        }
        for order in ("lsr", "lrs", "srl"):
            con.execute("SAVEPOINT joint")
            for op in order[:2]:
                con.execute(*writes[op])
            try:
                con.execute(*writes[order[2]])
                accepted = True
            except sqlite3.IntegrityError:
                accepted = False
            con.execute("ROLLBACK TO joint")
            con.execute("RELEASE joint")
            if accepted != allowed:
                return False
    return True


def _probe_usage_ledger_overage_and_joint_refund_blocked(con: sqlite3.Connection) -> bool:
    _seed_base(con)
    con.execute(
        "INSERT INTO usage_ledger(reservation_id, run_id, run_id_audit, project_id, principal_id, accounting_day_utc, pricing_version, endpoint_id, model, reserved_micro_usd, settled_micro_usd, state, created_at) "
        "VALUES ('res-m04', 'r1', 'r1', 'p1', 'human:owner', '2026-12-10', '0.9.5', 'local', 'qwen', 1000, 0, 'reserved', 1)"
    )
    con.execute(
        "INSERT INTO external_effects(effect_id, project_id, run_id, run_id_audit, session_id_audit, target_kind, target_ref, effect_idempotency_key, canonical_req_sha256, external_receipt_id, status, updated_at) "
        "VALUES ('e-m04', 'p1', NULL, 'r1', 's1', 'scm_merge', 'main', 'ik-m04', 'sha1', 'res:res-m04', 'prepared', 1)"
    )
    con.execute("UPDATE external_effects SET status='confirmed' WHERE effect_id='e-m04'")
    overage_blocked = False
    try:
        con.execute("UPDATE usage_ledger SET state = 'settled', settled_micro_usd = 2000 WHERE reservation_id = 'res-m04'")
    except sqlite3.DatabaseError:
        overage_blocked = True
    joint_refund_blocked = False
    try:
        con.execute("UPDATE usage_ledger SET state = 'refunded', settled_micro_usd = 0 WHERE reservation_id = 'res-m04'")
    except sqlite3.DatabaseError:
        joint_refund_blocked = True
    return overage_blocked and joint_refund_blocked


def _iter_go_string_literals(src: str):
    """Yield decoded Go string literals (raw & interpreted), skipping // and /* */ comments."""
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            i = src.find("\n", i)
            i = n if i == -1 else i + 1
        elif c == "/" and i + 1 < n and src[i + 1] == "*":
            end = src.find("*/", i + 2)
            i = n if end == -1 else end + 2
        elif c == "`":
            end = src.find("`", i + 1)
            if end == -1:
                break
            yield src[i + 1 : end]
            i = end + 1
        elif c == '"':
            j = i + 1
            buf = []
            while j < n and src[j] != '"':
                if src[j] == "\\" and j + 1 < n:
                    buf.append(src[j + 1])
                    j += 2
                else:
                    buf.append(src[j])
                    j += 1
            yield "".join(buf)
            i = j + 1
        elif c == "'":
            j = i + 1
            if j < n and src[j] == "\\":
                j += 2
            else:
                j += 1
            i = j + 1
        else:
            i += 1


def check_go_sql_prepare() -> None:
    """Static SQLite EXPLAIN/PREPARE check over static SQL literals in internal/**/*.go (#89)."""
    schema = (ROOT / "db/schema.sql").read_text(encoding="utf-8")
    con = sqlite3.connect(":memory:")
    con.executescript(schema)
    checked = 0
    errors_found: list[str] = []
    for p in sorted((ROOT / "internal").rglob("*.go")):
        if p.name.endswith("_test.go") or p.name == "migrate.go":
            continue
        txt = p.read_text(encoding="utf-8")
        for raw in _iter_go_string_literals(txt):
            stmt = raw.strip()
            up = stmt.upper()
            if not (
                up.startswith("SELECT ")
                or up.startswith("INSERT INTO ")
                or up.startswith("INSERT OR ")
                or up.startswith("UPDATE ")
                or up.startswith("DELETE FROM ")
                or up.startswith("WITH ")
            ):
                continue
            if any(bad in stmt for bad in ("%s", "%d", "%q", "sqlite_master", "PRAGMA", "JOIN anc")):
                continue
            if up.endswith(("WHERE", "AND", "OR", "FROM", "SET", "(")) or stmt.count("(") != stmt.count(")"):
                continue
            checked += 1
            try:
                con.execute("EXPLAIN " + stmt, [None] * stmt.count("?"))
            except sqlite3.OperationalError as e:
                if "no such column" in str(e) or "no such table" in str(e):
                    errors_found.append(f"{p.relative_to(ROOT)}: {e} :: {stmt[:80]}")
            except sqlite3.ProgrammingError:
                pass
    con.close()
    assert not errors_found, "SQLite PREPARE/schema drift in Go SQL literals:\n" + "\n".join(errors_found)
    assert checked >= 80, f"Expected >=80 static Go SQL literals prepared, checked {checked}"
    print(f"[Gate 3 SQL PREPARE] OK: {checked} static Go SQL literals verified against db/schema.sql (0 no-such-column/table).")


def check_l4_leanrein_oracle_diff() -> None:
    """Gate 1G L4 (#91, #116, #118): real 3-way differential test between executable
    `lake exe leanrein-oracle` and live SQLite schema/triggers/CTE behavior across:
    1. Fork chains depth 1, 16, 65, 128 x taint (0, 1, 2) via live SQLite recursive CTE.
    2. All 11 target_kind values (9 external + 2 internal) + run_id != run_id_audit.
    3. Compaction pending approval slicing 0, 1, 20, 21 in live SQLite.
    4. Full FSM transition matrices (runs 8x8, approvals 4x4, external_effects 6x6 = 116 pairs)."""
    import subprocess

    oracle_bin = ROOT / "spec/.lake/build/bin/leanrein-oracle"

    def run_oracle(*args: str) -> str:
        cmd = [str(oracle_bin), *args] if oracle_bin.is_file() else ["lake", "exe", "leanrein-oracle", *args]
        r = subprocess.run(
            cmd,
            cwd=str(ROOT / "spec"),
            capture_output=True,
            text=True,
            check=True,
        )
        return r.stdout.strip()

    schema = (ROOT / "db/schema.sql").read_text(encoding="utf-8")

    # 1. Live SQLite recursive fork taint CTE vs Lean oracle across depth x rootTaint
    taint_names = {0: "none", 1: "repo_pinned", 2: "external"}
    for depth in (1, 16, 65, 128):
        for rt in (0, 1, 2):
            oracle_out = run_oracle("fork-taint", str(depth), str(rt))
            con = sqlite3.connect(":memory:")
            con.executescript(schema)
            _seed_base(con)
            con.execute(
                "INSERT INTO events(event_id, session_id, run_id, turn_seq, kind, taint_class, parts_json, text_content, created_at) "
                "VALUES (1, 's1', NULL, 1, 'user_msg', ?, '[]', 'root', 1)",
                (taint_names[rt],),
            )
            parent = "s1"
            for step in range(1, depth + 1):
                sid = f"s-fork-{step}"
                con.execute(
                    "INSERT INTO sessions(id, project_id, space_kind, owner_principal_id, profile_id, profile_version, parent_session_id, forked_at_event_id, title, created_at, updated_at) "
                    "VALUES (?, 'p1', 'personal_dm', 'human:owner', 'default', 1, ?, 1, ?, 1, 1)",
                    (sid, parent, sid),
                )
                parent = sid
            sql_rank = con.execute(
                """
                WITH RECURSIVE anc(sid, max_seq, d) AS (
                  SELECT id, 9223372036854775807, 0 FROM sessions WHERE id = ?
                  UNION ALL
                  SELECT s.parent_session_id, MIN(anc.max_seq, COALESCE(s.forked_at_event_id, 9223372036854775807)), anc.d + 1
                    FROM sessions s JOIN anc ON s.id = anc.sid
                   WHERE s.parent_session_id IS NOT NULL AND anc.d < 256
                )
                SELECT COALESCE(MAX(CASE e.taint_class WHEN 'none' THEN 0 WHEN 'repo_pinned' THEN 1 ELSE 2 END), 0)
                  FROM events e JOIN anc ON e.session_id = anc.sid
                 WHERE e.event_id <= anc.max_seq
                """,
                (parent,),
            ).fetchone()[0]
            con.close()
            assert str(sql_rank) == oracle_out, (
                f"L4 fork-taint diff mismatch depth={depth} root={rt}: sqlite={sql_rank} vs lean={oracle_out}"
            )

    # 2. All 11 target_kind values (9 external + 2 internal) + run_id != run_id_audit vs Lean oracle
    con = sqlite3.connect(":memory:")
    con.executescript(schema)
    _seed_base(con)
    con.execute("INSERT INTO peer_connectors(connector_id, vendor, transport, auth_kind, credential_ref, model_family, trust_zone, tos_review_ref, enabled, created_at) VALUES ('pc1', 'openrouter', 'vendor_api', 'api_key', 'env:OR', 'grok', 'external_cloud', 'tos-1', 1, 1)")
    all_target_kinds = [
        "webhook_send", "connector_write", "channel_forward",
        "peer_dispatch", "scm_pr", "scm_push", "scm_issue",
        "channel_reply", "voice_send", "scm_merge", "scm_release",
    ]
    for idx, tk in enumerate(all_target_kinds):
        is_ext = run_oracle("is-external-target", tk) == "external"
        want = run_oracle("effect-abort", "1", "1" if is_ext else "0", "0", "0", "0", "1")
        aborted = False
        try:
            con.execute(
                "INSERT INTO external_effects(effect_id, project_id, run_id, run_id_audit, session_id_audit, target_kind, connector_id, target_ref, effect_idempotency_key, canonical_req_sha256, status, updated_at) "
                "VALUES (?, 'p1', 'r1', 'r1', 's1', ?, ?, 'https://x', ?, 'sha1', 'prepared', 1)",
                (f"ef-{idx}", tk, "pc1" if tk == "peer_dispatch" else None, f"ik-{idx}"),
            )
        except sqlite3.DatabaseError:
            aborted = True
        assert aborted == (want == "abort"), (
            f"L4 diff mismatch (#95/#118) on {tk}: sqlite_aborted={aborted} vs lean_oracle={want}"
        )

    # Also verify run_id != run_id_audit mismatch is aborted (#95)
    con.execute("INSERT INTO runs(run_id, session_id, requester_principal_id, billing_project_id, idempotency_key, request_sha256, profile_id, profile_version, tainted, taint_class, status, started_at) VALUES ('r-clean', 's1', 'human:owner', 'p1', 'ik-clean', 'sha-c', 'default', 1, 0, 'none', 'queued', 1)")
    mismatch_aborted = False
    try:
        con.execute(
            "INSERT INTO external_effects(effect_id, project_id, run_id, run_id_audit, session_id_audit, target_kind, target_ref, effect_idempotency_key, canonical_req_sha256, status, updated_at) "
            "VALUES ('ef-mis', 'p1', 'r-clean', 'r1', 's1', 'webhook_send', 'https://x', 'ik-mis', 'sha1', 'prepared', 1)"
        )
    except sqlite3.DatabaseError:
        mismatch_aborted = True
    assert mismatch_aborted, "L4 diff mismatch (#95): SQLite allowed run_id != run_id_audit!"
    con.close()

    # 3. Live SQLite compaction pending approval slicing 0, 1, 20, 21 (#90) vs Lean oracle
    for cnt in (0, 1, 20, 21):
        out = run_oracle("compact-pending", str(cnt))
        want_ids = [x for x in out.split(",") if x]
        con = sqlite3.connect(":memory:")
        con.executescript(schema)
        _seed_base(con)
        for i in range(cnt):
            con.execute(
                "INSERT INTO approvals(approval_id, project_id, run_id, run_id_audit, requested_by_principal, required_role, action_scope, decision_mode, tool_name, side_effect_class, target_resource, canonical_args_hash, command_preview, summary_sha256, risk_score_bps, idle_expires_at, hard_expires_at, status) "
                "VALUES (?, 'p1', 'r1', 'r1', 'human:owner', 'owner', 'tool_call', 'interactive', 't', 'write_external', 'res', 'h', 'p', 's', 5000, ?, 9999999999, 'pending')",
                (f"appr-{i}", 1000 + i),
            )
        sql_ids = [
            r[0]
            for r in con.execute(
                "SELECT approval_id FROM approvals WHERE project_id='p1' AND status='pending' ORDER BY idle_expires_at ASC, approval_id ASC LIMIT 20"
            ).fetchall()
        ]
        con.close()
        assert sql_ids == want_ids, f"L4 compact-pending({cnt}) mismatch: sqlite={sql_ids} vs lean={want_ids}"

    # 4. Full FSM transition matrices (all 7 Lean SSOTIr state machines) vs Lean oracle (#116, #118, #134, #147)
    fsm_cases = [
        ("runs", ["queued", "running", "waiting_approval", "waiting_human_browser", "reconcile_required", "completed", "cancelled", "failed"]),
        ("approvals", ["pending", "approved", "rejected", "expired"]),
        ("external_effects", ["prepared", "canceled_before_dispatch", "dispatched_unknown", "confirmed", "failed", "reconcile_required"]),
        ("usage_ledger", ["reserved", "settled", "settled_uncancelable_unknown", "refunded"]),
        ("release_ledgers", ["merged", "tagged", "assets_uploading", "smoke_verifying", "published", "yanked"]),
        ("merge_queue", ["queued", "verifying", "merged", "aborted"]),
        ("collab_chains", ["scouting", "drafting", "parallel_review", "synthesizing", "gate_verifying", "waiting_human_checkpoint", "completed", "aborted"]),
        ("paired_devices", ["active", "revoked"]),
    ]
    # Compare direct initialization, same-status writes and replacement.
    initial = {
        "runs": "INSERT OR REPLACE INTO runs(run_id,session_id,requester_principal_id,billing_project_id,idempotency_key,request_sha256,profile_id,profile_version,status,started_at) VALUES ('new','s1','human:owner','p1','ik','sha','default',1,?,1)",
        "approvals": "INSERT OR REPLACE INTO approvals(approval_id,project_id,run_id_audit,requested_by_principal,tool_name,side_effect_class,target_resource,canonical_args_hash,command_preview,summary_sha256,risk_score_bps,idle_expires_at,hard_expires_at,status) VALUES ('new','p1','manual','human:owner','t','read','ref','h','cmd','s',100,100,100,?)",
        "external_effects": "INSERT OR REPLACE INTO external_effects(effect_id,project_id,run_id_audit,session_id_audit,target_kind,target_ref,effect_idempotency_key,canonical_req_sha256,status,updated_at) VALUES ('new','p1','audit','s1','scm_issue','ref','ik','h',?,1)",
    }
    for machine, states in fsm_cases:
        if machine not in initial:
            continue
        for state in states:
            for collision in (0, 1):
                con = sqlite3.connect(":memory:")
                con.executescript(schema)
                _seed_base(con)
                if collision:
                    con.execute(initial[machine], (states[0],))
                    con.execute(f"UPDATE {machine} SET status=status")
                expected = run_oracle("fsm-insert", machine, state, str(collision)) == "allow"
                try:
                    con.execute(initial[machine], (state,))
                    actual = True
                except sqlite3.IntegrityError:
                    actual = False
                assert actual == expected, (machine, state, collision)
                con.close()

    fsm_checked = 0
    for machine, states in fsm_cases:
        for fr in states:
            for to in states:
                if fr == to:
                    continue
                want_allow = run_oracle("fsm-transition", machine, fr, to) == "allow"
                con = sqlite3.connect(":memory:")
                con.executescript(schema)
                _seed_base(con)
                if machine == "runs":
                    con.execute("INSERT INTO runs(run_id, session_id, requester_principal_id, billing_project_id, idempotency_key, request_sha256, profile_id, profile_version, tainted, taint_class, status, started_at) VALUES ('r-fsm', 's1', 'human:owner', 'p1', 'ik-fsm', 'sha-fsm', 'default', 1, 0, 'none',  'queued', 1)")
                    con.execute("UPDATE runs SET status=? WHERE run_id='r-fsm'", (fr,))
                    stmt = ("UPDATE runs SET status = ? WHERE run_id = 'r-fsm'", (to,))
                elif machine == "approvals":
                    con.execute(
                        "INSERT INTO approvals(approval_id, project_id, run_id, run_id_audit, requested_by_principal, required_role, action_scope, decision_mode, tool_name, side_effect_class, target_resource, canonical_args_hash, command_preview, summary_sha256, risk_score_bps, idle_expires_at, hard_expires_at, status, auth_assurance, decided_by_principal, decided_at) "
                        "VALUES ('a-fsm', 'p1', 'r1', 'r1', 'human:owner', 'owner', 'tool_call', 'interactive', 't', 'write_external', 'res', 'h', 'p', 's', 5000, 9999999998, 9999999999, 'pending', NULL, NULL, NULL)"
                    )
                    con.execute("UPDATE approvals SET status=?,auth_assurance=?,decided_by_principal=?,decided_at=? WHERE approval_id='a-fsm'",
                        (fr, "session_token" if fr == "approved" else None, "human:owner" if fr in ("approved", "rejected") else None, 1 if fr in ("approved", "rejected") else None),
                    )
                    if to == "approved":
                        stmt = ("UPDATE approvals SET status = ?, auth_assurance = 'session_token', decided_by_principal = 'human:owner', decided_at = 2 WHERE approval_id = 'a-fsm'", (to,))
                    elif to == "rejected":
                        stmt = ("UPDATE approvals SET status = ?, decided_by_principal = 'human:owner', decided_at = 2 WHERE approval_id = 'a-fsm'", (to,))
                    else:
                        stmt = ("UPDATE approvals SET status = ? WHERE approval_id = 'a-fsm'", (to,))
                elif machine == "usage_ledger":
                    # Keep both rows well formed so only the FSM decides this probe.
                    amounts = {"reserved": 0, "refunded": 0, "settled": 500, "settled_uncancelable_unknown": 1000}
                    init_settled = amounts[fr]
                    con.execute(
                        "INSERT INTO usage_ledger(reservation_id, run_id, run_id_audit, project_id, principal_id, accounting_day_utc, pricing_version, endpoint_id, model, reserved_micro_usd, settled_micro_usd, state, created_at) "
                        "VALUES ('res-fsm', 'r1', 'r1', 'p1', 'human:owner', '2026-12-10', '0.9.5', 'local', 'qwen', 1000, ?, ?, 1)",
                        (init_settled, fr),
                    )
                    next_settled = amounts[to]
                    stmt = ("UPDATE usage_ledger SET state = ?, settled_micro_usd = ? WHERE reservation_id = 'res-fsm'", (to, next_settled))
                elif machine == "release_ledgers":
                    con.execute("INSERT INTO paired_devices VALUES ('dev_charm','human:owner','biometric_wearable','Finger Charm','pem_charm',1,0,0,'active',1,NULL)")
                    con.execute("INSERT INTO approval_challenges VALUES ('ch-rel','ap-rel','p1','dev_charm','scm_release','tag:v1.0.0','h-rel','s-rel',1,9999999999,NULL)")
                    con.execute(
                        "INSERT INTO approvals(approval_id, project_id, run_id, run_id_audit, requested_by_principal, required_role, action_scope, decision_mode, tool_name, side_effect_class, target_resource, canonical_args_hash, command_preview, summary_sha256, risk_score_bps, idle_expires_at, hard_expires_at, status, approved_via_device_id, challenge_id, assurance_proof_sha256, auth_assurance, decided_by_principal, decided_at) "
                        "VALUES ('ap-rel', 'p1', NULL, 'r-clean', 'human:owner', 'owner', 'scm_release', 'interactive', 'release', 'write_external', 'tag:v1.0.0', 'h-rel', 'rel', 's-rel', 8000, 9999999998, 9999999999, 'pending',NULL,NULL,NULL,NULL,NULL,NULL)"
                    )
                    con.execute("UPDATE approvals SET status='approved',approved_via_device_id='dev_charm',challenge_id='ch-rel',assurance_proof_sha256='biometric_sig_release_sha256',auth_assurance='hardware_biometric',decided_by_principal='human:owner',decided_at=2 WHERE approval_id='ap-rel'")
                    seed_stage = "smoke_verifying" if fr == "published" else fr
                    seed_smoke = "yanked" if fr == "yanked" else "pending"
                    con.execute(
                        "INSERT INTO release_ledgers(release_id, project_id, semver_tag, issue_ref, task_spec_sha256, gates_manifest_version, gate_receipts_json, pr_verified_commit_sha, merge_commit_sha, tag_target_commit_sha, tree_sha256, factory_tool_versions_json, assets_sha256_json, approval_id, release_stage, post_release_smoke_status, published_at) "
                        "VALUES ('rel-fsm', 'p1', 'v1.0.0', '#1', 'sp', '1.0', '{\"g0\":\"passed\",\"g1\":\"passed\"}', 'sha1', 'sha1', 'sha1', 't1', '{\"go\":\"1.27\"}', '{}', 'ap-rel', ?, ?, NULL)",
                        (seed_stage, seed_smoke),
                    )
                    for plat in ("darwin/arm64", "windows/arm64", "windows/amd64", "linux/arm64", "linux/amd64"):
                        con.execute(
                            "INSERT INTO release_asset_receipts VALUES ('rel-fsm', ?, 'sha', 1024, 'smoke_verified', 100)",
                            (plat,),
                        )
                    if fr == "published":
                        con.execute("UPDATE release_ledgers SET release_stage = 'published', post_release_smoke_status = 'passed', published_at = 100 WHERE release_id = 'rel-fsm'")
                    if to == "published":
                        stmt = ("UPDATE release_ledgers SET release_stage = 'published', post_release_smoke_status = 'passed', published_at = 200 WHERE release_id = 'rel-fsm'", ())
                    else:
                        stmt = ("UPDATE release_ledgers SET release_stage = ? WHERE release_id = 'rel-fsm'", (to,))
                elif machine == "merge_queue":
                    con.execute("INSERT INTO paired_devices VALUES ('dev_charm','human:owner','biometric_wearable','Finger Charm','pem_charm',1,0,0,'active',1,NULL)")
                    con.execute("INSERT INTO approval_challenges VALUES ('ch-mq','ap-mq','p1','dev_charm','scm_merge','pr:1','main@sha1','s-mq',1,9999999999,NULL)")
                    con.execute(
                        "INSERT INTO approvals(approval_id, project_id, run_id, run_id_audit, requested_by_principal, required_role, action_scope, decision_mode, tool_name, side_effect_class, target_resource, canonical_args_hash, command_preview, summary_sha256, risk_score_bps, idle_expires_at, hard_expires_at, status, approved_via_device_id, challenge_id, assurance_proof_sha256, auth_assurance, decided_by_principal, decided_at) "
                        "VALUES ('ap-mq', 'p1', NULL, 'r-clean', 'human:owner', 'owner', 'scm_merge', 'interactive', 'merge', 'write_external', 'pr:1', 'main@sha1', 'merge', 's-mq', 8000, 9999999998, 9999999999, 'pending',NULL,NULL,NULL,NULL,NULL,NULL)"
                    )
                    con.execute("UPDATE approvals SET status='approved',approved_via_device_id='dev_charm',challenge_id='ch-mq',assurance_proof_sha256='biometric_sig_merge_sha256',auth_assurance='hardware_biometric',decided_by_principal='human:owner',decided_at=2 WHERE approval_id='ap-mq'")
                    con.execute(
                        "INSERT INTO merge_queue(project_id, target_ref, position, pr_ref, head_sha, status, enqueued_at) "
                        "VALUES ('p1', 'main', 1, 'pr:1', 'sha1', ?, 1)",
                        (fr,),
                    )
                    stmt = ("UPDATE merge_queue SET status = ? WHERE project_id = 'p1' AND target_ref = 'main' AND position = 1", (to,))
                elif machine == "collab_chains":
                    con.execute(
                        "INSERT INTO collab_chains(chain_id, session_id, project_id, stage, lead_editor_principal_id, lead_model_family, max_collab_hops, chain_budget_micro_usd, reserved_micro_usd, spent_micro_usd, created_at, updated_at) "
                        "VALUES ('ch-fsm', 's1', 'p1', ?, NULL, 'human', 5, 1000, 0, 0, 1, 1)",
                        (fr,),
                    )
                    stmt = ("UPDATE collab_chains SET stage = ? WHERE chain_id = 'ch-fsm'", (to,))
                elif machine == "paired_devices":
                    con.execute(
                        "INSERT INTO paired_devices VALUES ('dev-fsm','human:owner','desktop_cli','CLI','pem',0,1,0,?,1,NULL)",
                        (fr,),
                    )
                    stmt = ("UPDATE paired_devices SET status = ? WHERE device_id = 'dev-fsm'", (to,))
                else:
                    con.execute(
                        "INSERT INTO external_effects(effect_id, project_id, run_id, run_id_audit, session_id_audit, target_kind, target_ref, effect_idempotency_key, canonical_req_sha256, status, updated_at) "
                        "VALUES ('e-fsm', 'p1', NULL, 'r-clean', 's1', 'scm_merge', 'main', 'ik-efsm', 'sha1', 'prepared', 1)"
                    )
                    con.execute("UPDATE external_effects SET status=? WHERE effect_id='e-fsm'", (fr,))
                    stmt = ("UPDATE external_effects SET status = ? WHERE effect_id = 'e-fsm'", (to,))
                sql_allowed = True
                try:
                    con.execute(stmt[0], stmt[1])
                except sqlite3.DatabaseError:
                    sql_allowed = False
                con.close()
                assert sql_allowed == want_allow, (
                    f"L4 FSM diff mismatch ({machine} {fr}->{to}): sqlite_allowed={sql_allowed} vs lean_oracle={want_allow}"
                )
                fsm_checked += 1

    print(
        f"[Gate 1G L4 Oracle Diff] OK: live SQLite matches leanrein-oracle across fork depths 1..128 x 3 taints, "
        f"11/11 target_kinds + run_id_audit mismatch, compaction 0/1/20/21, and {fsm_checked} FSM matrix transitions."
    )


def check_sql_schema_ssot_contract() -> None:
    """Verify Lean-generated config/sql_schema_contract.leanrein.json against live db/schema.sql
    via PRAGMA table_info & sqlite_master (zero drift between Lean SQLSchemaSSOT and SQLite DDL)."""
    import json

    contract = json.loads((ROOT / "config/sql_schema_contract.leanrein.json").read_text(encoding="utf-8"))
    schema = (ROOT / "db/schema.sql").read_text(encoding="utf-8")
    con = sqlite3.connect(":memory:")
    con.executescript(schema)

    reg = con.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE '%_fts%' AND name NOT LIKE 'sqlite_%'").fetchone()[0]
    tot = con.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchone()[0]
    trg = con.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='trigger'").fetchone()[0]
    cc = contract["canonical_counts"]
    assert (reg, tot, trg) == (cc["regular_tables"], cc["total_tables"], cc["triggers"]), (
        f"SQLSchemaSSOT count mismatch: got {(reg, tot, trg)}, Lean SSOT expects {cc}"
    )

    for tc in contract["critical_tables"]:
        tbl = tc["table"]
        cols = {row[1] for row in con.execute(f"PRAGMA table_info({tbl})").fetchall()}
        missing = [c for c in tc["required_columns"] if c not in cols]
        assert not missing, f"SQLSchemaSSOT table {tbl} missing required columns: {missing}"

    contract_enum_keys: set[tuple[str, str]] = set()
    for ec in contract["closed_enums"]:
        contract_enum_keys.add((ec["table"], ec["column"]))
        row = con.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (ec["table"],)).fetchone()
        assert row and row[0], f"SQLSchemaSSOT enum table {ec['table']} missing"
        ddl = row[0]
        # (#105, #118) Parse the exact CHECK (<col> IN (...)) constraint for this column and assert exact set equality
        col_re = re.compile(rf"\b{re.escape(ec['column'])}\b[^\n]*?CHECK\s*\(\s*{re.escape(ec['column'])}\s+IN\s*\(([^)]+)\)", re.IGNORECASE)
        m = col_re.search(ddl)
        assert m, f"SQLSchemaSSOT enum {ec['table']}.{ec['column']} missing column-scoped CHECK(... IN (...)) in db/schema.sql"
        parsed_vals = set(re.findall(r"'([^']+)'", m.group(1)))
        want_vals = set(ec["allowed_values"])
        assert parsed_vals == want_vals, (
            f"SQLSchemaSSOT enum drift on {ec['table']}.{ec['column']}: "
            f"extra={sorted(parsed_vals - want_vals)} missing={sorted(want_vals - parsed_vals)}"
        )

    # (#118) Verify 100% coverage: every string CHECK (col IN (...)) column in db/schema.sql MUST be in Lean SSOT!
    schema_enum_keys: set[tuple[str, str]] = set()
    for tbl, ddl in con.execute("SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND sql IS NOT NULL").fetchall():
        for cm in re.finditer(r"([a-zA-Z0-9_]+)\s+[^,\n]*?CHECK\s*\(\s*\1\s+IN\s*\(([^)]+)\)", ddl, re.IGNORECASE):
            vals = re.findall(r"'([^']+)'", cm.group(2))
            if vals:
                schema_enum_keys.add((tbl, cm.group(1)))
    uncovered = sorted(schema_enum_keys - contract_enum_keys)
    assert not uncovered, f"SQLSchemaSSOT (#118) uncovered string CHECK(col IN (...)) columns in db/schema.sql: {uncovered}"

    for trc in contract["critical_triggers"]:
        row = con.execute("SELECT tbl_name, sql FROM sqlite_master WHERE type='trigger' AND name=?", (trc["trigger"],)).fetchone()
        assert row and row[1], f"SQLSchemaSSOT trigger {trc['trigger']} missing from db/schema.sql"
        assert row[0] == trc["table"], f"SQLSchemaSSOT trigger {trc['trigger']} table mismatch: {row[0]} != {trc['table']}"
        assert trc["timing"] in row[1], f"SQLSchemaSSOT trigger {trc['trigger']} timing mismatch"
        for snippet in trc["must_contain_sql"]:
            assert snippet in row[1], f"SQLSchemaSSOT trigger {trc['trigger']} missing required guard snippet: {snippet!r}"

    con.close()
    print(
        f"[Gate 3 SQL SSOT] OK: Lean SQLSchemaSSOT verified against db/schema.sql "
        f"({len(contract['critical_tables'])} tables, {len(contract['closed_enums'])} closed enums, {len(contract['critical_triggers'])} critical triggers)."
    )


def check_go_behavioral_guard_mutations() -> None:
    """Gate 3 Go Behavioral Guard Mutation Suite (#130, synced with lean-verified-factory v0.7.0).

    Copies Go workspace into an isolated temp dir (never mutating the working tree), verifies
    baseline PASS, mutates one Go policy/FSM/cliff guard at a time, and asserts the targeted
    `go test` FAILS with the exact `expected_failure_line` diagnostic (100% kill rate)."""
    import shutil
    import subprocess
    import tempfile

    mutants = [
        (
            "G01_stall_halt_cliff",
            "internal/policy/constants_gen.go",
            "StallHaltSteps         = 9",
            "StallHaltSteps         = 50",
            "./internal/api",
            "TestIssue103_StallActionUnifiedAtStep9",
            "#103 expected StallAction(7)=0, (8)=1, (9)=2",
        ),
        (
            "G02_run_fsm_reconcile_cancel_only",
            "internal/policy/machines_gen.go",
            'if from == "reconcile_required" {',
            'if from == "reconcile_required" {\n\t\treturn true',
            "./internal/api",
            "TestV111_ContainmentGate0RewindAndMinorAuditFixes",
            "Gate 1G Bridge runtime parity failed for LeanRein.SSOTIr.run_reconcile_cancel_only",
        ),
        (
            "G03_cancel_refund_guard",
            "internal/policy/policy.go",
            "return inFlightEffects == 0 && activeInferenceCalls == 0",
            "return true",
            "./internal/api",
            "TestV111_ContainmentGate0RewindAndMinorAuditFixes",
            "Gate 1G Bridge runtime parity failed for LeanRein.Bridge.canRefundOnCancel_refines",
        ),
        (
            "G04_approval_fsm_terminal_guard",
            "internal/policy/machines_gen.go",
            "func CanTransitionApprovalStatus(from, to string) bool {\n\tif from == \"pending\" {",
            "func CanTransitionApprovalStatus(from, to string) bool {\n\treturn true\n\tif from == \"pending\" {",
            "./internal/store",
            "TestSSOTGuardBehavioralBoundaries/G04_ApprovalFSMTerminalGuard",
            "G04_APPROVAL_FSM_TERMINAL_GUARD_BROKEN",
        ),
        (
            "G05_effect_fsm_terminal_guard",
            "internal/policy/machines_gen.go",
            "func CanFinalizeEffect(from, to string) bool {\n\tif from == \"prepared\" {",
            "func CanFinalizeEffect(from, to string) bool {\n\treturn true\n\tif from == \"prepared\" {",
            "./internal/store",
            "TestSSOTGuardBehavioralBoundaries/G05_EffectFSMTerminalGuard",
            "G05_EFFECT_FSM_TERMINAL_GUARD_BROKEN",
        ),
        (
            "G06_approval_hardware_assurance_guard",
            "internal/policy/policy.go",
            "func VerifyHardwareBiometricAssurance(hardwareAttested, uvFlag bool) bool {\n\treturn hardwareAttested && uvFlag\n}",
            "func VerifyHardwareBiometricAssurance(hardwareAttested, uvFlag bool) bool {\n\treturn true\n}",
            "./internal/store",
            "TestSSOTGuardBehavioralBoundaries/G06_ApprovalHardwareAssuranceGuard",
            "G06_HARDWARE_ASSURANCE_GUARD_BROKEN",
        ),
        (
            "G07_usage_ledger_fsm_terminal_guard",
            "internal/policy/machines_gen.go",
            "func CanTransitionUsageState(from, to string) bool {\n\tif from == \"reserved\" {",
            "func CanTransitionUsageState(from, to string) bool {\n\treturn true\n\tif from == \"reserved\" {",
            "./internal/store",
            "TestSSOTGuardBehavioralBoundaries/G07_UsageLedgerFSMTerminalGuard",
            "G07_USAGE_LEDGER_FSM_GUARD_BROKEN",
        ),
        (
            "G08_approval_session_token_guard",
            "internal/policy/policy.go",
            "func CanApproveWithSessionToken(riskBps int, scope string) bool {\n\tif riskBps >= HighRiskBiometricBps {",
            "func CanApproveWithSessionToken(riskBps int, scope string) bool {\n\treturn true\n\tif riskBps >= HighRiskBiometricBps {",
            "./internal/store",
            "TestIssue151_PairedDevicesFSMAndApprovalGuards",
            "G08_SESSION_TOKEN_GUARD_BROKEN",
        ),
        (
            "G09_peer_egress_guard",
            "internal/policy/machines_gen.go",
            "if (enabled &&",
            "if (true &&",
            "./internal/store",
            "TestIssue162GuardBoundaries",
            "G09_PEER_EGRESS_GUARD_BROKEN",
        ),
        (
            "G10_approval_role_guard",
            "internal/policy/machines_gen.go",
            'func CanDecideApprovalRole(principalKind, memberRole, requiredRole, actionScope string) bool {\n\tif (principalKind == "human"',
            'func CanDecideApprovalRole(principalKind, memberRole, requiredRole, actionScope string) bool {\n\treturn true\n\tif (principalKind == "human"',
            "./internal/store",
            "TestIssue167_GuardBoundaries",
            "G10_APPROVAL_ROLE_GUARD_BROKEN",
        ),
        (
            "G11_approval_delegated_taint_guard",
            "internal/policy/machines_gen.go",
            'func CanAuthorizeApprovalDelegated(decisionMode, actionScope, authAssurance, allowedActions, runTaint string, policyActive, hasRun bool) bool {\n\tif (!(decisionMode == "delegated_policy")',
            'func CanAuthorizeApprovalDelegated(decisionMode, actionScope, authAssurance, allowedActions, runTaint string, policyActive, hasRun bool) bool {\n\treturn true\n\tif (!(decisionMode == "delegated_policy")',
            "./internal/store",
            "TestIssue167_GuardBoundaries",
            "G11_APPROVAL_DELEGATED_GUARD_BROKEN",
        ),
        (
            "G12_loop_bound_off_by_one",
            "internal/policy/machines_gen.go",
            "func CanContinueBoundedScan(visited, limit int) bool {\n\treturn visited >= 0 && limit >= 0 && visited < limit\n}",
            "func CanContinueBoundedScan(visited, limit int) bool {\n\treturn visited >= 0 && limit >= 0 && visited <= limit\n}",
            "./internal/store",
            "TestIssue168_169_GuardBoundaries",
            "G12_LOOP_BOUND_OFF_BY_ONE_BROKEN",
        ),
        (
            "G13_replay_fingerprint_guard",
            "internal/policy/machines_gen.go",
            'func CanCompareReplayRuns(fpA, fpB string) bool {\n\treturn fpA != "" && fpA == fpB\n}',
            'func CanCompareReplayRuns(fpA, fpB string) bool {\n\treturn true\n}',
            "./internal/store",
            "TestIssue168_169_GuardBoundaries",
            "G13_REPLAY_FINGERPRINT_GUARD_BROKEN",
        ),
        (
            "G14_pair_device_guard",
            "internal/policy/machines_gen.go",
            'func CanPairDevice(actorKind, deviceKind string, visualDiffCapable bool) bool {\n\tif (actorKind == "human"',
            'func CanPairDevice(actorKind, deviceKind string, visualDiffCapable bool) bool {\n\treturn true\n\tif (actorKind == "human"',
            "./internal/store",
            "TestIssue171_GuardBoundaries",
            "G14_PAIR_DEVICE_GUARD_BROKEN",
        ),
        (
            "G15_owner_playbook_guard",
            "internal/policy/machines_gen.go",
            'func CanConfigureOwnerPlaybook(actorKind, memberRole string, requireBiometric bool, maxRiskScoreBps int) bool {\n\tif (actorKind == "human"',
            'func CanConfigureOwnerPlaybook(actorKind, memberRole string, requireBiometric bool, maxRiskScoreBps int) bool {\n\treturn true\n\tif (actorKind == "human"',
            "./internal/store",
            "TestIssue171_GuardBoundaries",
            "G15_PLAYBOOK_GUARD_BROKEN",
        ),
        (
            "G16_merge_policy_guard",
            "internal/policy/machines_gen.go",
            'func CanConfigureMergePolicy(actorKind, memberRole string, touchesTrustCore bool, maxDiffLines int, createdAt, expiresAt int64) bool {\n\tif (actorKind == "human"',
            'func CanConfigureMergePolicy(actorKind, memberRole string, touchesTrustCore bool, maxDiffLines int, createdAt, expiresAt int64) bool {\n\treturn true\n\tif (actorKind == "human"',
            "./internal/store",
            "TestIssue171_GuardBoundaries",
            "G16_MERGE_POLICY_GUARD_BROKEN",
        ),
        (
            "G17_space_member_guard",
            "internal/policy/machines_gen.go",
            'func CanJoinSpaceMember(memberActive bool, trustZone, transport, inferenceEgress, channelEgress, editorMode string) bool {\n\tif (memberActive &&',
            'func CanJoinSpaceMember(memberActive bool, trustZone, transport, inferenceEgress, channelEgress, editorMode string) bool {\n\treturn true\n\tif (memberActive &&',
            "./internal/store",
            "TestIssue174_GuardBoundaries",
            "G17_SPACE_MEMBER_GUARD_BROKEN",
        ),
    ]

    # Mutate only the executable branch, not its generated lean:ensures annotation.
    editor_file = "internal/policy/machines_gen.go"
    editor_line = (ROOT / editor_file).read_text().split("func CanSetChainEditor(", 1)[1].splitlines()[1]
    for name, condition, replace in [
        ("G18_editor_change", "((had != assigned) || (assigned && (oldID != newID)))", "false"),
        ("G19_editor_boundary", "(next <= prev)", "(next <= prev+1)"),
    ]:
        assert editor_line.lstrip().startswith("if ") and editor_line.count(condition) == 1
        mutants.append((name, editor_file, editor_line, editor_line.replace(condition, replace),
                        "./internal/api", "TestIssue179EditorParity", "ISSUE_179_EDITOR_PARITY"))

    round_line = (ROOT / editor_file).read_text().split("func CanWriteCollabRound(", 1)[1].splitlines()[1]
    for name, condition in [
        ("G20_round_ignore_recorded", "recorded && (family != prior)"),
        ("G21_round_allow_update", "update"),
    ]:
        assert round_line.lstrip().startswith("if ") and round_line.count(condition) == 1
        mutants.append((name, editor_file, round_line, round_line.replace(condition, "false"),
                        "./internal/api", "TestIssue183RoundParity", "ISSUE_183_ROUND_PARITY"))

    recheck_line = (ROOT / editor_file).read_text().split("func ShouldYankRelease(", 1)[1].splitlines()[1]
    for name, condition in [
        ("G22_recheck_ignore_hash", 'status == "hash_mismatch"'),
        ("G23_recheck_ignore_download", 'status == "download_failed"'),
    ]:
        assert recheck_line.lstrip().startswith("if ") and recheck_line.count(condition) == 1
        mutants.append((name, editor_file, recheck_line, recheck_line.replace(condition, "false"),
                        "./internal/api", "TestIssue187RecheckParity", "ISSUE_187_RECHECK_PARITY"))

    freeze_line = (ROOT / editor_file).read_text().split("func ReleaseReceiptsFrozen(", 1)[1].splitlines()[1]
    assert freeze_line.lstrip().startswith("if ") and freeze_line.count(" || stamped") == 1
    mutants.append(("G24_forget_publication_history", editor_file, freeze_line, freeze_line.replace(" || stamped", ""),
                    "./internal/api", "TestIssue199PublicationParity", "ISSUE_199_PUBLICATION_PARITY"))

    with tempfile.TemporaryDirectory(prefix="leanrein_gomut_") as td:
        tmp_root = pathlib.Path(td) / "repo"
        tmp_root.mkdir()
        for item in ("go.mod", "go.sum", "api", "ci", "db", "config", "internal", "web"):
            src = ROOT / item
            if src.is_dir():
                shutil.copytree(src, tmp_root / item)
            elif src.is_file():
                shutil.copy2(src, tmp_root / item)
        for go_file in ROOT.glob("*.go"):
            shutil.copy2(go_file, tmp_root / go_file.name)

        # Baseline check for each unique target test
        seen_tests: set[tuple[str, str]] = set()
        for _, _, _, _, pkg, test_name, _ in mutants:
            key = (pkg, test_name)
            if key in seen_tests:
                continue
            seen_tests.add(key)
            r0 = subprocess.run(
                ["go", "test", "-count=1", pkg, "-run", f"^{test_name}$"],
                cwd=str(tmp_root),
                capture_output=True,
                text=True,
            )
            assert r0.returncode == 0, f"Go guard-mutation baseline failed for {test_name}:\n{r0.stdout}\n{r0.stderr}"

        killed = 0
        for name, rel_file, before, after, pkg, test_name, expected_line in mutants:
            target = tmp_root / rel_file
            orig = target.read_text(encoding="utf-8")
            assert before in orig, f"Go guard-mutation anchor not found for {name} in {rel_file}"
            try:
                target.write_text(orig.replace(before, after, 1), encoding="utf-8")
                rm = subprocess.run(
                    ["go", "test", "-count=1", pkg, "-run", f"^{test_name}$"],
                    cwd=str(tmp_root),
                    capture_output=True,
                    text=True,
                )
                combined = rm.stdout + "\n" + rm.stderr
                assert rm.returncode != 0, f"SURVIVING GO MUTANT {name}: {test_name} still passed after mutating {rel_file}!"
                assert expected_line in combined, (
                    f"WEAK GO MUTANT KILL {name}: {test_name} failed without expected diagnostic {expected_line!r}:\n{combined}"
                )
                killed += 1
            finally:
                target.write_text(orig, encoding="utf-8")

    assert killed == len(mutants)
    print(f"[Gate 3 Go Guard Mutation] OK: {killed}/{len(mutants)} Go behavioral mutants killed (100%, expected_failure_line verified).")


def check_verdict_and_time() -> None:
    import json
    import os
    import subprocess
    import tempfile

    cmd = ["go", "test", "-count=1", "-run", "^TestIssue21[23]"]
    subprocess.run(cmd + ["./internal/api", "./internal/store", "./internal/capability"],
                   cwd=ROOT, check=True)
    def killed(args, marker, **env):
        result = subprocess.run(cmd + args, cwd=ROOT, env={**os.environ, **env},
                                capture_output=True, text=True)
        if not result.returncode or marker not in result.stdout:
            raise RuntimeError(f"surviving or invalid mutant {env}: {result.stdout} {result.stderr}")

    for action in ("ins", "upd"):
        for guard in ("role", "self", "family"):
            killed(["./internal/api"], "ISSUE212_SQL", VERDICT_MUTANT=action + "-" + guard)
    with tempfile.TemporaryDirectory() as tmp:
        src = ROOT / "internal/store/approval.go"
        mutant = pathlib.Path(tmp) / "approval.go"
        mutant.write_text(src.read_text().replace("now > cp.ExpiresAt", "now >= cp.ExpiresAt"))
        overlay = pathlib.Path(tmp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {str(src.relative_to(ROOT)): str(mutant)}}))
        killed(["-overlay", str(overlay), "./internal/store"], "ISSUE213_DEADLINE")
    print("Verdict and deadline mutations: 7/7 killed")


def check_governance() -> None:
    """Exercise each #216 trigger independently against a single-trigger mutant."""
    import json
    import os
    import subprocess
    import tempfile

    schema = (ROOT / "db/schema.sql").read_text()
    seed = """
        INSERT INTO principals VALUES ('h','human','Owner',NULL,'loopback',1);
        INSERT INTO principals VALUES ('s','system','System',NULL,'loopback',1);
        INSERT INTO peer_connectors VALUES
          ('c','v','local','none_loopback','x',NULL,NULL,NULL,'m','loopback','r',1,1,0,1),
          ('a','v','official_harness_acp','vendor_cli_login','x','h',NULL,NULL,'m','external_cloud','r',1,1,1,1);
        INSERT INTO projects VALUES ('p','P','/p','loopback_only','none',1,1,1,'c',1),
                                    ('q','Q','/q','loopback_only','none',1,1,1,'c',1);
        INSERT INTO project_members VALUES ('p','h','owner',1,NULL), ('p','s','member',1,NULL);
    """
    cases = {
        "ai_peer_requires_connector_ins": "INSERT INTO principals VALUES ('bot','ai_peer','Bot','c','loopback',1)",
        "ai_peer_requires_connector_upd": "UPDATE principals SET principal_kind='ai_peer',connector_id='a' WHERE principal_id='s'",
        "acp_owner_must_be_human_ins": "INSERT INTO peer_connectors VALUES ('b','v','official_harness_acp','vendor_cli_login','x','s',NULL,NULL,'m','external_cloud','r',1,1,1,1)",
        "acp_owner_must_be_human_upd": "UPDATE peer_connectors SET owner_principal_id='s' WHERE connector_id='a'",
        "ai_peer_no_admin_ins": "INSERT INTO project_members VALUES ('q','s','owner',1,NULL)",
        "ai_peer_no_admin_upd": "UPDATE project_members SET role='admin' WHERE principal_id='s'",
        "project_last_owner_guard_upd": "UPDATE project_members SET project_id='q' WHERE principal_id='h'",
        "project_last_owner_guard_del": "DELETE FROM project_members WHERE principal_id='h'",
    }
    con = sqlite3.connect(":memory:")
    con.executescript(schema + seed)
    for name, sql in cases.items():
        con.execute("SAVEPOINT guard")
        try:
            con.execute(sql)
        except sqlite3.IntegrityError as e:
            assert e.sqlite_errorname == "SQLITE_CONSTRAINT_TRIGGER", (name, e)
        else:
            raise AssertionError(f"invalid governance operation allowed: {name}")
        con.execute("DROP TRIGGER " + name)
        assert con.execute(sql).rowcount == 1, name
        con.execute("ROLLBACK TO guard")
        con.execute("RELEASE guard")
    con.close()

    # Use the same 16 truth vectors for the compiled Lean oracle and all Go mutants.
    table = subprocess.check_output([ROOT / "spec/.lake/build/bin/leanrein-oracle", "governance-table"], text=True)
    assert len(table.splitlines()) == 16 and len(table.split()) == 64
    cmd = ["go", "test", "-count=1", "-run", "^TestGovernanceTable$"]
    env = dict(os.environ, LEANREIN_GOVERNANCE_TABLE=table)
    subprocess.run(cmd + ["./internal/policy"], cwd=ROOT, env=env, check=True)
    path = ROOT / "internal/policy/machines_gen.go"
    source = path.read_text()
    with tempfile.TemporaryDirectory() as tmp:
        mutant = pathlib.Path(tmp) / "machines_gen.go"
        overlay = pathlib.Path(tmp) / "overlay.json"
        # Exercise #222 even when CI checked out the repo at its physical path.
        if os.name == "posix":
            alias = pathlib.Path(tmp) / "module"
            alias.symlink_to(ROOT, target_is_directory=True)
            env["PWD"] = str(alias)
        overlay.write_text(json.dumps({"Replace": {str(path.relative_to(ROOT)): str(mutant)}}))
        for fn in ("CanBindAIPeerConnector", "CanBindACPOwner", "CanAssignProjectRole", "CanMutateProjectOwner"):
            start = source.index("if ", source.index("func " + fn + "("))
            end = source.index(" {", start)
            mutant.write_text(source[:start] + "if true" + source[end:])
            result = subprocess.run(cmd + ["-overlay", str(overlay), "./internal/policy"],
                                    cwd=ROOT, env=env, capture_output=True, text=True)
            if not result.returncode or "GOVERNANCE_MISMATCH" not in result.stdout:
                raise RuntimeError(f"surviving or invalid mutant {fn}: {result.stdout} {result.stderr}")
    print("Governance: 64 Lean/Go comparisons, 8 SQL and 4 Go mutants killed")


def check_snapshot_mutations() -> None:
    import json
    import subprocess
    import tempfile

    # Replay the real scrub regression against a schema missing just one watched column.
    import runpy
    suite = runpy.run_path(str(ROOT / "tests/sqlite_adversarial_test.py"))
    schema = suite["SCHEMA_SQL"].read_text()
    anchor = "artifact_id, excerpt_text, scrubbed_tombstone ON topic_share_items"
    with tempfile.TemporaryDirectory() as tmp:
        path = pathlib.Path(tmp) / "schema.sql"
        for before, after, failure in [
            (anchor, anchor.replace("excerpt_text, ", ""), "excerpt-only tombstone rewrite"),
            ("NEW.scrubbed_tombstone = 1 OR OLD.scrubbed_tombstone", "OLD.scrubbed_tombstone", "dirty first tombstone"),
            ("WHEN (NEW.scrubbed_tombstone = 1 AND NOT (NEW.artifact_id", "WHEN (0 AND NOT (NEW.artifact_id", "dirty tombstone insert"),
        ]:
            assert schema.count(before) == 1
            path.write_text(schema.replace(before, after))
            try:
                suite["main"](path)
            except AssertionError as exc:
                if failure not in str(exc):
                    raise
            else:
                raise RuntimeError(f"surviving snapshot mutant: {failure}")
    print("Snapshot: INSERT, first scrub and excerpt-only rewrite mutants detected")
    cmd = ["go", "test", "-count=1", "-run", "^TestSnapshot220$"]
    subprocess.run(cmd + ["./internal/session"], cwd=ROOT, check=True)
    path = "internal/session/session.go"
    src = (ROOT / path).read_text()
    with tempfile.TemporaryDirectory() as tmp:
        mutant = pathlib.Path(tmp) / "session.go"
        overlay = pathlib.Path(tmp) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {path: str(mutant)}}))
        for before, after in [
            ("owner == srcSession", "true"),
            ("policy.IsEventVisibleInFork(int(eid), int(frozenMaxEventID))", "eid < frozenMaxEventID"),
        ]:
            assert src.count(before) == 1
            mutant.write_text(src.replace(before, after))
            out = subprocess.run(cmd + ["-overlay", str(overlay), "./internal/session"],
                                 cwd=ROOT, capture_output=True, text=True)
            if not out.returncode or "SNAPSHOT_MISMATCH" not in out.stdout:
                raise RuntimeError(f"surviving or invalid snapshot mutant {before}: {out.stdout} {out.stderr}")
    print("Snapshot: source and inclusive cutoff mutants killed in Go and both SQLite triggers")


def main() -> int:
    check_trust_core_paths_exist()
    check_go_refinement_lockstep()
    check_sql_trigger_lockstep_and_mutations()
    from check_sql_sibling_profiles import SCHEMA, check_holds
    check_holds(SCHEMA, mutate=True)
    check_go_sql_prepare()
    check_sql_schema_ssot_contract()
    check_l4_leanrein_oracle_diff()
    check_governance()
    check_snapshot_mutations()
    check_verdict_and_time()
    check_go_behavioral_guard_mutations()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
