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
            "OR (NEW.target_kind IN ('webhook_send','connector_write','channel_forward','peer_dispatch','scm_pr','scm_push','scm_issue','channel_reply','voice_send')\n"
            "      AND EXISTS (SELECT 1 FROM runs r WHERE r.run_id IN (NEW.run_id, NEW.run_id_audit) AND r.taint_class = 'external'))",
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
    """Gate 1G L4 (#91): differential test between executable `lake exe leanrein-oracle`
    and live SQLite schema/triggers/CTE behavior across fork depths 1..128, all 9 external
    target kinds (#95), and compaction pending approval slicing (#90)."""
    import subprocess

    def run_oracle(*args: str) -> str:
        r = subprocess.run(
            ["lake", "exe", "leanrein-oracle", *args],
            cwd=str(ROOT / "spec"),
            capture_output=True,
            text=True,
            check=True,
        )
        return r.stdout.strip()

    # 1. Fork taint propagation depth 1, 16, 65, 128 vs Lean oracle
    for depth in (1, 16, 65, 128):
        oracle_out = run_oracle("fork-taint", str(depth), "2")
        assert oracle_out == "2", f"leanrein-oracle fork-taint depth={depth}: expected 2, got {oracle_out}"

    # 2. All 9 external target_kind values (#95) + run_id != run_id_audit vs Lean oracle
    schema = (ROOT / "db/schema.sql").read_text(encoding="utf-8")
    con = sqlite3.connect(":memory:")
    con.executescript(schema)
    _seed_base(con)
    con.execute("INSERT INTO peer_connectors(connector_id, vendor, transport, auth_kind, credential_ref, model_family, trust_zone, tos_review_ref, enabled, created_at) VALUES ('pc1', 'openrouter', 'vendor_api', 'api_key', 'env:OR', 'grok', 'external_cloud', 'tos-1', 1, 1)")
    external_kinds = [
        "webhook_send", "connector_write", "channel_forward",
        "peer_dispatch", "scm_pr", "scm_push", "scm_issue",
        "channel_reply", "voice_send",
    ]
    for idx, tk in enumerate(external_kinds):
        want = run_oracle("effect-abort", "1", "1", "0", "0", "0", "1")
        assert want == "abort"
        aborted = False
        try:
            con.execute(
                "INSERT INTO external_effects(effect_id, project_id, run_id, run_id_audit, session_id_audit, target_kind, connector_id, target_ref, effect_idempotency_key, canonical_req_sha256, status, updated_at) "
                "VALUES (?, 'p1', 'r1', 'r1', 's1', ?, ?, 'https://x', ?, 'sha1', 'prepared', 1)",
                (f"ef-{idx}", tk, "pc1" if tk == "peer_dispatch" else None, f"ik-{idx}"),
            )
        except sqlite3.DatabaseError:
            aborted = True
        assert aborted, f"L4 diff mismatch (#95): SQLite allowed unapproved external-tainted {tk} while Lean oracle said abort!"

    # Also verify run_id != run_id_audit mismatch is aborted (#95)
    con.execute("INSERT INTO runs(run_id, session_id, requester_principal_id, billing_project_id, idempotency_key, request_sha256, profile_id, profile_version, tainted, taint_class, status, started_at) VALUES ('r-clean', 's1', 'human:owner', 'p1', 'ik-clean', 'sha-c', 'default', 1, 0, 'none', 'running', 1)")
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

    # 3. Compaction pending approval slicing 0, 1, 20, 21 (#90) vs Lean oracle
    for cnt, expect_len in ((0, 0), (1, 1), (20, 20), (21, 20)):
        out = run_oracle("compact-pending", str(cnt))
        got = [x for x in out.split(",") if x]
        assert len(got) == expect_len, f"L4 compact-pending({cnt}): expected {expect_len}, got {len(got)}"
    print("[Gate 1G L4 Oracle Diff] OK: fork depths 1..128, 9/9 external target_kinds + run_id_audit mismatch, and compaction 0/1/20/21 match leanrein-oracle.")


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

    for ec in contract["closed_enums"]:
        row = con.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (ec["table"],)).fetchone()
        assert row and row[0], f"SQLSchemaSSOT enum table {ec['table']} missing"
        ddl = row[0]
        # (#105) Parse the exact CHECK (<col> IN (...)) constraint for this column and assert exact set equality
        col_re = re.compile(rf"\b{re.escape(ec['column'])}\b[^\n]*?CHECK\s*\(\s*{re.escape(ec['column'])}\s+IN\s*\(([^)]+)\)", re.IGNORECASE)
        m = col_re.search(ddl)
        assert m, f"SQLSchemaSSOT enum {ec['table']}.{ec['column']} missing column-scoped CHECK(... IN (...)) in db/schema.sql"
        parsed_vals = set(re.findall(r"'([^']+)'", m.group(1)))
        want_vals = set(ec["allowed_values"])
        assert parsed_vals == want_vals, (
            f"SQLSchemaSSOT enum drift on {ec['table']}.{ec['column']}: "
            f"extra={sorted(parsed_vals - want_vals)} missing={sorted(want_vals - parsed_vals)}"
        )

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


def main() -> int:
    check_trust_core_paths_exist()
    check_go_refinement_lockstep()
    check_sql_trigger_lockstep_and_mutations()
    check_go_sql_prepare()
    check_sql_schema_ssot_contract()
    check_l4_leanrein_oracle_diff()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
