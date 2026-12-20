#!/usr/bin/env python3
"""Gate 3 SQLite Kernel & Adversarial Trigger Suite for LeanRein v0.9.5.

Loads `db/schema.sql` into SQLite 3 with `PRAGMA foreign_keys = ON` and verifies:
  - Exact table and trigger counts from the Lean-generated SQL contract
  - Principals & peer_connectors transport x trust_zone & official_harness_acp human owner binding
  - Project last-owner protection, non-human admin block, and revocation cascades
  - Space members 2-axis egress & workspace_worktree prohibition for external_cloud / ACP
  - Monotonic runs.taint_class escalation (none -> repo_pinned -> external, never downward)
  - Japanese trigram FTS5 search (`events_fts`, `topic_share_items_fts`) + author deletion tombstone
    scrubbing (`[deleted_by_author]`) + topic/artifact safe detach triggers + tombstone irreversibility
  - External effects 2-axis egress guard, ACP owner-run guard, project egress downgrade eviction &
    consent_external_ai revocation automatic Outbox cancellation + payload wipe
  - MIOU stdio `mcp_servers` SHA-256 pinning & `owner_playbooks` biometric guard
  - Paired biometric devices (`biometric_wearable` visual_diff spoofing block), 1-time `approval_challenges`
    atomic consumption & replay block, `trust_core_override` visual_diff_capable enforcement, and
    `delegated_policy` external-taint release block + owner demotion automatic policy revocation
  - `collab_chains` epoch increment + `spent + reserved <= budget`, `collab_rounds` immutability,
    and `review_verdicts` self-review & model_family spoofing blocks
  - `merge_queue` live-entry uniqueness & approved `scm_merge` enforcement
  - 5-target `release_ledgers` + `release_asset_receipts` (<= 30 MiB, all 5 smoke_verified),
    post-publish immutability, `release_rechecks` automatic `yanked` transition, and old `runs` cleanup safety.
"""
from __future__ import annotations

import json
import pathlib
import sqlite3
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCHEMA_SQL = ROOT / "db" / "schema.sql"


def expect_abort(con: sqlite3.Connection, label: str, sql: str, params: tuple = ()) -> None:
    try:
        with con:
            con.execute(sql, params)
    except sqlite3.IntegrityError:
        return
    raise AssertionError(f"Expected SQLite IntegrityError/ABORT for [{label}], but statement succeeded!")


def designate(con: sqlite3.Connection, principal: str | None) -> None:
    if principal in ("agent:qwen", "human:owner"):
        con.execute("""UPDATE space_members SET collab_role='observer', editor_mode='none'
                       WHERE session_id='sess1' AND collab_role='lead_editor'""")
        con.execute("""UPDATE space_members SET collab_role='lead_editor', editor_mode='artifact_only'
                       WHERE session_id='sess1' AND principal_id=?""", (principal,))


def check_editor_vectors(con: sqlite3.Connection) -> int:
    """Replay the Lean oracle on the real triggers and kill two valid SQL mutations."""
    rows = json.loads((ROOT / "config/oracle_vectors.leanrein.json").read_text())["editor_vectors"]
    old_ids = ("", "agent:qwen", "human:owner")
    targets = (("", "qwen"), ("agent:qwen", "qwen"), ("agent:qwen", "other"),
               ("agent:grok", "grok"), ("agent:claude", "claude"), ("human:owner", "local"))
    cases = {(True, old, new, family, 2, epoch)
             for old in old_ids for new, family in targets for epoch in (1, 2, 3, 4)}
    cases.update((False, "", new, family, 0, 1) for new, family in targets)
    assert len(rows) == len(cases) == 78
    assert {(v["update"], v["oldID"], v["newID"], v["family"], v["prev"], v["next"])
            for v in rows} == cases
    insert = """INSERT INTO collab_chains(chain_id,session_id,project_id,stage,
        lead_editor_principal_id,lead_model_family,editor_epoch,created_at,updated_at)
        VALUES ('editor-probe','sess1','proj1','scouting',?,?,?,1,1)"""
    update = """UPDATE collab_chains SET lead_editor_principal_id=?,lead_model_family=?,
        editor_epoch=? WHERE chain_id='editor-probe'"""
    errors = {
        "lead_editor_principal_id must be space lead_editor and lead_model_family must match connector",
        "collab_chains.editor_epoch must not decrease",
        "lead_editor_principal_id must hold collab_role=lead_editor in space_members",
        "lead_model_family must match bound peer_connector model_family",
        "changing lead_editor_principal_id requires incrementing editor_epoch",
    }

    def probe(v: dict) -> bool:
        con.execute("SAVEPOINT editor_case")
        try:
            old, new = v["oldID"], v["newID"]
            assert (bool(old), bool(new)) == (v["had"], v["assigned"])
            if v["update"]:
                designate(con, old)
                con.execute(insert, (old or None, "qwen" if old == "agent:qwen" else "local", v["prev"]))
            designate(con, new)
            role, model = con.execute("""SELECT
                (SELECT collab_role FROM space_members WHERE session_id='sess1' AND principal_id=?),
                (SELECT model_family FROM peer_connectors JOIN principals USING(connector_id)
                 WHERE principal_id=?)""", (new or None, new or None)).fetchone()
            assert (role or "", model or "", model is not None) == (v["role"], v["model"], v["bound"])
            try:
                changed = con.execute(update if v["update"] else insert, (new or None, v["family"], v["next"]))
            except sqlite3.IntegrityError as exc:
                if str(exc) not in errors:
                    raise
                return False
            assert changed.rowcount == 1
            return True
        finally:
            con.execute("ROLLBACK TO editor_case")
            con.execute("RELEASE editor_case")

    for v in rows:
        assert probe(v) == v["allow"], v
    ddl = con.execute("""SELECT sql FROM sqlite_master WHERE type='trigger'
                         AND name='chain_lead_editor_guard_upd'""").fetchone()[0]
    anchor = "AND NEW.editor_epoch <= OLD.editor_epoch"
    assert ddl.count(anchor) == 1
    for replacement, delta in (("AND 0", 0), (anchor + " + 1", 1)):
        con.execute("SAVEPOINT editor_mutant")
        try:
            con.execute("DROP TRIGGER chain_lead_editor_guard_upd")
            con.execute(ddl.replace(anchor, replacement))
            mismatches = [v for v in rows if probe(v) != v["allow"]]
            assert mismatches and all(v["update"] and v["oldID"] != v["newID"]
                                      and v["next"] - v["prev"] == delta for v in mismatches)
        finally:
            con.execute("ROLLBACK TO editor_mutant")
            con.execute("RELEASE editor_mutant")
    print("[Gate 3] #179: 78 Lean/SQLite editor vectors passed, 2/2 SQL mutants killed")
    return len(rows) + 2


def check_publication_history(con: sqlite3.Connection) -> int:
    """#199: start with a draft, keep rel_095 as an unrelated release."""
    rows = json.loads((ROOT / "config/oracle_vectors.leanrein.json").read_text())["publication_vectors"]
    frozen = {(v["stage"], v["stamped"]): v["frozen"] for v in rows}
    stages = ("merged", "tagged", "assets_uploading", "smoke_verifying", "published", "yanked")
    assert len(rows) == len(frozen) == 12
    for stage in stages:
        for stamped in (False, True):
            assert frozen[stage, stamped] == (stage == "published" or stamped)

    def snapshot():
        return tuple(con.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall()
                     for table in ("release_ledgers", "release_asset_receipts", "release_rechecks"))

    count = 0

    def probe(sql: str, reason: str | None, affected: int = 1):
        nonlocal count
        before = snapshot()
        con.execute("SAVEPOINT receipt_write")
        try:
            try:
                n = con.execute(sql).rowcount
            except sqlite3.IntegrityError as exc:
                assert reason and reason in str(exc), (sql, str(exc), reason)
                assert snapshot() == before, sql
            else:
                assert reason is None and n == affected, (sql, n, reason)
                assert snapshot() != before, sql
            count += 1
        finally:
            con.execute("ROLLBACK TO receipt_write")
            con.execute("RELEASE receipt_write")

    draft = """INSERT OR REPLACE INTO release_ledgers VALUES ('r199','proj1','v1.9.9','#199','task',NULL,
        '1.9.9','{"g0":"passed"}','sha','sha','sha','tree','{"go":"1.27"}','{}','ap199','merged','pending',NULL,NULL,NULL)"""
    update = "UPDATE release_asset_receipts SET verified_at=verified_at+1 WHERE release_id='r199'"
    delete = "DELETE FROM release_asset_receipts WHERE release_id='r199' AND target_platform='linux/amd64'"
    reason = "published release_asset_receipts"
    protected = "published release cannot be replaced"
    initial = snapshot()
    con.execute("SAVEPOINT history_fixture")
    try:
        con.execute("""INSERT INTO approval_challenges VALUES
            ('ch199','ap199','proj1','dev_charm','scm_release','tag:v1.9.9','args199','sum199',1100,1500,NULL)""")
        con.execute("""INSERT INTO approvals VALUES ('ap199','proj1','run1','run1',NULL,'human:owner','owner',
            'scm_release','interactive',NULL,NULL,'release','write_external','ext','tag:v1.9.9','args199',
            'release v1.9.9','sum199',7500,9999999998,9999999999,'pending',NULL,NULL,NULL,NULL,NULL,NULL,NULL)""")
        con.execute("UPDATE approvals SET status='approved',approved_via_device_id='dev_charm',challenge_id='ch199',assurance_proof_sha256='biometric_sig_release_199',auth_assurance='hardware_biometric',decided_by_principal='human:owner',decided_at=1210 WHERE approval_id='ap199'")
        con.execute(draft)
        con.execute("""INSERT INTO release_asset_receipts SELECT 'r199',target_platform,asset_sha256,byte_size,
            upload_status,verified_at FROM release_asset_receipts WHERE release_id='rel_095'""")
        receipts = "SELECT * FROM release_asset_receipts WHERE release_id='r199' ORDER BY target_platform"
        original = con.execute(receipts).fetchall()
        assert len(original) == 5
        probe("UPDATE release_ledgers SET published_at=0 WHERE release_id='r199'", "first publication")
        probe("""UPDATE release_ledgers SET release_stage='published',post_release_smoke_status='passed'
            WHERE release_id='r199'""", "CHECK constraint failed")

        for stage, status in [(s, None) for s in stages] + [("published", "hash_mismatch"), ("published", "download_failed")]:
            con.execute("SAVEPOINT history_case")
            try:
                # Zero is a valid timestamp. Absence is represented only by NULL.
                stamp = 0 if stage == "published" else None
                con.execute("""UPDATE release_ledgers SET release_stage=?,post_release_smoke_status=?,published_at=?
                    WHERE release_id='r199'""", (stage, "passed" if stamp is not None else "pending", stamp))
                if status:
                    con.execute("INSERT INTO release_rechecks VALUES ('rc199','r199','linux/amd64','bad',?,1350)", (status,))
                observed = con.execute("SELECT release_stage,published_at FROM release_ledgers WHERE release_id='r199'").fetchone()
                assert observed == ("yanked" if status else stage, stamp)
                locked = frozen[observed[0], stamp is not None]
                probe(update, reason if locked else None, 5)
                probe(delete, reason if locked else None)
                if locked:
                    for value in ("NULL", "1"):
                        probe(f"UPDATE release_ledgers SET published_at={value} WHERE release_id='r199'", "first publication")
                    probe("UPDATE release_ledgers SET release_id='renamed' WHERE release_id='r199'", "identity is immutable")
                    probe("DELETE FROM release_ledgers WHERE release_id='r199'", "published release cannot be deleted")
                    probe(draft, protected)
                    probe(draft.replace("'r199'", "'other'"), protected)
                    probe("UPDATE OR REPLACE release_ledgers SET release_id='r199' WHERE release_id='rel_095'", protected)
                    probe("""INSERT OR REPLACE INTO release_asset_receipts
                        VALUES ('r199','linux/amd64','replaced',1,'smoke_verified',1)""", reason)
                    probe("""UPDATE OR REPLACE release_asset_receipts SET release_id='r199'
                        WHERE release_id='rel_095' AND target_platform='linux/amd64'""", reason)
                    probe("""UPDATE OR REPLACE release_asset_receipts SET rowid=(SELECT rowid FROM release_asset_receipts
                        WHERE release_id='r199' LIMIT 1) WHERE release_id='rel_095' AND target_platform='linux/amd64'""", reason)
                    if not status:
                        probe("""UPDATE release_ledgers SET release_stage='yanked',published_at=NULL
                            WHERE release_id='r199'""", "first publication")
                if status == "hash_mismatch":
                    # Each original statement must now succeed with the corresponding
                    # published-only mutation. A syntax error or wrong rejection fails the test.
                    for name, sql, n in (("release_receipt_after_publish_guard", update, 5),
                                         ("release_receipt_after_publish_del_guard", delete, 1)):
                        ddl = con.execute("SELECT sql FROM sqlite_schema WHERE type='trigger' AND name=?", (name,)).fetchone()[0]
                        old = ddl.replace(" OR l.published_at IS NOT NULL", "")
                        assert old != ddl
                        con.execute("SAVEPOINT published_only")
                        try:
                            con.execute("DROP TRIGGER " + name)
                            con.execute(old)
                            probe(sql, None, n)
                        finally:
                            con.execute("ROLLBACK TO published_only")
                            con.execute("RELEASE published_only")
                        probe(sql, reason)
                assert con.execute(receipts).fetchall() == original
            finally:
                con.execute("ROLLBACK TO history_case")
                con.execute("RELEASE history_case")
    finally:
        con.execute("ROLLBACK TO history_fixture")
        con.execute("RELEASE history_fixture")
    assert snapshot() == initial
    print(f"[Gate 3] #199: 12 publication vectors, 8 histories, {count} SQL writes, 2/2 published-only mutants killed")
    return count


def check_recheck_vectors(con: sqlite3.Connection) -> int:
    """#187: keep rel_095 published as a witness against cross-release updates."""
    rows = json.loads((ROOT / "config/oracle_vectors.leanrein.json").read_text())["recheck_vectors"]
    stages = ("merged", "tagged", "assets_uploading", "smoke_verifying", "published", "yanked")
    statuses = ("passed", "hash_mismatch", "download_failed")
    assert len(rows) == 18 and {(v["stage"], v["status"]) for v in rows} == {
        (stage, status) for stage in stages for status in statuses}
    sibling = con.execute("SELECT * FROM release_ledgers WHERE release_id='rel_095'").fetchone()
    assert sibling and sibling[15:17] == ("published", "passed")
    con.execute("SAVEPOINT recheck_fixture")
    try:
        con.execute("""INSERT INTO approval_challenges VALUES
            ('ch187','ap187','proj1','dev_charm','scm_release','tag:v1.8.7','args187','sum187',1100,1500,NULL)""")
        con.execute("""INSERT INTO approvals VALUES ('ap187','proj1','run1','run1',NULL,'human:owner','owner',
            'scm_release','interactive',NULL,NULL,'release','write_external','ext','tag:v1.8.7','args187',
            'release v1.8.7','sum187',7500,9999999998,9999999999,'pending',NULL,NULL,NULL,NULL,NULL,NULL,NULL)""")
        con.execute("UPDATE approvals SET status='approved',approved_via_device_id='dev_charm',challenge_id='ch187',assurance_proof_sha256='biometric_sig_release_187',auth_assurance='hardware_biometric',decided_by_principal='human:owner',decided_at=1210 WHERE approval_id='ap187'")
        con.execute("""INSERT INTO release_ledgers VALUES ('r187','proj1','v1.8.7','#187','task',NULL,'1.8.7',
            '{"g0":"passed"}','sha','sha','sha','tree','{"go":"1.27"}','{}','ap187','merged','pending',NULL,NULL,NULL)""")
        con.execute("""INSERT INTO release_asset_receipts SELECT 'r187',target_platform,asset_sha256,byte_size,
            upload_status,verified_at FROM release_asset_receipts WHERE release_id='rel_095'""")

        def probe(v: dict) -> bool:
            con.execute("SAVEPOINT recheck_case")
            try:
                stage, status = v["stage"], v["status"]
                smoke = "passed" if stage == "published" else "failed"
                con.execute("""UPDATE release_ledgers SET release_stage=?,post_release_smoke_status=?,published_at=?
                    WHERE release_id='r187'""", (stage, smoke, 1300 if stage == "published" else None))
                con.execute("INSERT INTO release_rechecks VALUES ('rc187','r187','linux/amd64','hash',?,1400)", (status,))
                actual = con.execute("""SELECT release_stage,post_release_smoke_status
                    FROM release_ledgers WHERE release_id='r187'""").fetchone()
                assert con.execute("SELECT * FROM release_ledgers WHERE release_id='rel_095'").fetchone() == sibling
                assert v["yank"] == (stage == "published" and status != "passed")
                return actual == (v["next"], "yanked" if v["yank"] else smoke)
            finally:
                con.execute("ROLLBACK TO recheck_case")
                con.execute("RELEASE recheck_case")

        for v in rows:
            assert probe(v), v
        ddl = con.execute("""SELECT sql FROM sqlite_master WHERE type='trigger'
            AND name='release_recheck_auto_yank'""").fetchone()[0]
        anchor = "NEW.check_status != 'passed'"
        assert ddl.count(anchor) == 1
        for keep, missing in (("hash_mismatch", "download_failed"), ("download_failed", "hash_mismatch")):
            con.execute("DROP TRIGGER release_recheck_auto_yank")
            con.execute(ddl.replace(anchor, f"NEW.check_status = '{keep}'"))
            mismatches = [(v["stage"], v["status"]) for v in rows if not probe(v)]
            assert mismatches == [("published", missing)], mismatches
    finally:
        con.execute("ROLLBACK TO recheck_fixture")
        con.execute("RELEASE recheck_fixture")
    print("[Gate 3] #187: 18 Lean/SQLite recheck vectors passed, 2/2 SQL mutants killed")
    return len(rows) + 2


def check_round_vectors(con: sqlite3.Connection) -> int:
    """Replay #183 against the installed triggers. Only the intended ABORT counts."""
    rows = json.loads((ROOT / "config/oracle_vectors.leanrein.json").read_text())["round_vectors"]
    agent, owner = "agent:qwen", "human:owner"
    cases = {(False, editor, lead, family, "qwen", model, prior)
             for editor, lead, model in [(agent, agent, "qwen"), (agent, agent, "other"),
                                         (owner, owner, None), (owner, "human:alice", None),
                                         (None, owner, None), (None, "", None)]
             for family in ("qwen", "other") for prior in (None, "qwen", "other", "")}
    cases.update({(False, owner, owner, "", "", None, ""),
                  (False, owner, owner, "", "", None, "qwen"),
                  (True, owner, owner, "qwen", "qwen", None, "qwen"),
                  (True, agent, agent, "qwen", "qwen", "qwen", "other")})
    fields = ("update", "chainLead", "lead", "family", "chainFamily", "model", "prior")
    assert len(rows) == len(cases) == 52 and {tuple(v[k] for k in fields) for v in rows} == cases
    insert = """INSERT INTO collab_rounds VALUES ('round-probe',1,'sha',?,?,'["human:alice"]',2,1000)"""
    mismatch = "collab_rounds lead_principal_id and lead_model_family must match chain lead and bound model family"
    immutable = "collab_rounds rows are immutable; open round_no + 1"

    def probe(v: dict) -> bool:
        con.execute("SAVEPOINT round_case")
        try:
            if v["lead"] == "":
                con.execute("INSERT INTO principals VALUES ('','human','Empty',NULL,'loopback',1)")
            designate(con, v["chainLead"])
            con.execute("""INSERT INTO collab_chains(chain_id,session_id,project_id,stage,
                         lead_editor_principal_id,lead_model_family,created_at,updated_at)
                         VALUES ('round-probe','sess1','proj1','parallel_review',?,?,1,1)""",
                        (v["chainLead"], v["chainFamily"]))
            if v["model"] is not None:
                con.execute("UPDATE peer_connectors SET model_family=? WHERE connector_id='c_local'", (v["model"],))
            if v["prior"] is not None:
                con.execute("INSERT INTO run_model_families VALUES ('round-probe',?,?,'ep')", (v["lead"], v["prior"]))
            args = (v["lead"], v["family"])
            if v["update"]:
                con.execute(insert, args)
            try:
                if v["update"]:
                    # Both values satisfy the column CHECK. Exercise a no-op and a real change.
                    changed = con.execute("UPDATE collab_rounds SET min_distinct_families=? WHERE chain_id='round-probe'",
                                          (2 if v["lead"] == owner else 3,))
                else:
                    changed = con.execute(insert, args)
            except sqlite3.IntegrityError as exc:
                if str(exc) != (immutable if v["update"] else mismatch):
                    raise
                return False
            assert changed.rowcount == 1
            return True
        finally:
            con.execute("ROLLBACK TO round_case")
            con.execute("RELEASE round_case")

    for v in rows:
        assert probe(v) == v["allow"], v
    for trigger, anchor, replacement, expected in [
        ("collab_round_guard_ins", "AND EXISTS (SELECT 1 FROM run_model_families",
         "AND 0 AND EXISTS (SELECT 1 FROM run_model_families",
         [v for v in rows if not v["update"] and v["lead"] == v["chainLead"] == owner
          and v["family"] == v["chainFamily"] and v["prior"] not in (None, v["family"])]),
        ("collab_round_immutable", "BEFORE UPDATE ON collab_rounds",
         "BEFORE UPDATE ON collab_rounds WHEN 0", [v for v in rows if v["update"]]),
    ]:
        ddl = con.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (trigger,)).fetchone()[0]
        assert ddl.count(anchor) == 1
        con.execute("SAVEPOINT round_mutant")
        try:
            con.execute("DROP TRIGGER " + trigger)
            con.execute(ddl.replace(anchor, replacement))
            mismatches = [v for v in rows if probe(v) != v["allow"]]
            assert mismatches and mismatches == expected, (trigger, mismatches)
        finally:
            con.execute("ROLLBACK TO round_mutant")
            con.execute("RELEASE round_mutant")
    print("[Gate 3] #183: 52 Lean/SQLite round vectors passed, 2/2 SQL mutants killed")
    return len(rows) + 2


def main(schema_path: pathlib.Path = SCHEMA_SQL) -> int:
    con = sqlite3.connect(":memory:")
    con.execute("PRAGMA foreign_keys = ON;")
    assert con.execute("PRAGMA foreign_keys;").fetchone()[0] == 1
    con.executescript(schema_path.read_text(encoding="utf-8"))
    con.execute("PRAGMA foreign_keys = ON;")

    reg_tables = con.execute(
        "SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE '%_fts%' AND name NOT LIKE 'sqlite_%'"
    ).fetchone()[0]
    tot_tables = con.execute(
        "SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
    ).fetchone()[0]
    triggers = con.execute(
        "SELECT count(*) FROM sqlite_master WHERE type='trigger'"
    ).fetchone()[0]
    cc = json.loads((ROOT / "config/sql_schema_contract.leanrein.json").read_text(encoding="utf-8"))["canonical_counts"]
    want = (cc["regular_tables"], cc["total_tables"], cc["triggers"])
    assert (reg_tables, tot_tables, triggers) == want, (
        f"Schema count mismatch: got {(reg_tables, tot_tables, triggers)}, expected {want}"
    )
    assertions = 1

    # 1. Principals & Peer Connectors
    with con:
        con.execute("INSERT INTO principals VALUES ('human:owner','human','TSG',NULL,'loopback',1000)")
        con.execute("INSERT INTO principals VALUES ('human:alice','human','Alice',NULL,'loopback',1000)")
        con.execute("INSERT INTO principals VALUES ('human:outsider','human','Outsider',NULL,'loopback',1000)")
        con.execute("INSERT INTO principals VALUES ('system:core','system','LeanRein Core',NULL,'loopback',1000)")

    expect_abort(
        con,
        "vendor_api in loopback forbidden",
        "INSERT INTO peer_connectors VALUES ('c_bad','openai','vendor_api','api_key','key:1',NULL,NULL,NULL,'gpt','loopback','tos:1',60,2000000,1,1000)",
    )
    expect_abort(
        con,
        "official_harness_acp non-human owner forbidden",
        "INSERT INTO peer_connectors VALUES ('c_acp_bad','anthropic','official_harness_acp','vendor_cli_login','cli:bad','system:core',NULL,NULL,'claude','external_cloud','tos:ant',30,100000,1,1000)",
    )
    assertions += 2

    with con:
        con.execute("INSERT INTO peer_connectors VALUES ('c_grok','xai','vendor_api','api_key','key:grok',NULL,NULL,NULL,'grok','external_cloud','tos:xai',60,2000000,1,1000)")
        con.execute("INSERT INTO peer_connectors VALUES ('c_astra','openai','vendor_api','api_key','key:gpt',NULL,NULL,NULL,'gpt','external_cloud','tos:oai',60,2000000,1,1000)")
        con.execute("INSERT INTO peer_connectors VALUES ('c_claude','anthropic','official_harness_acp','vendor_cli_login','cli:claude','human:owner',NULL,NULL,'claude','external_cloud','tos:ant',30,2000000,1,1000)")
        con.execute("INSERT INTO peer_connectors VALUES ('c_local','leansonic','local','none_loopback','local:none',NULL,NULL,NULL,'qwen','loopback','tos:local',600,0,1,1000)")

    expect_abort(
        con,
        "ai_peer trust_zone mismatch with connector",
        "INSERT INTO principals VALUES ('agent:grok','ai_peer','Grok','c_grok','loopback',1000)",
    )
    with con:
        con.execute("INSERT INTO principals VALUES ('agent:grok','ai_peer','Grok','c_grok','external_cloud',1000)")
        con.execute("INSERT INTO principals VALUES ('agent:astra','ai_peer','Astra','c_astra','external_cloud',1000)")
        con.execute("INSERT INTO principals VALUES ('agent:claude','ai_peer','Claude','c_claude','external_cloud',1000)")
        con.execute("INSERT INTO principals VALUES ('agent:qwen','ai_peer','QwenLocal','c_local','loopback',1000)")
    assertions += 2

    # 2. Projects, Members, Last-Owner Guard & Profiles/Sessions/Spaces
    with con:
        con.execute("INSERT INTO projects VALUES ('proj1','LeanRein','/repo/leanrein','cloud_allowed','standard',5000000,3,5,'cfg_sha1',1000)")
        con.execute("INSERT INTO projects VALUES ('proj_local','Airgap','/repo/airgap','loopback_only','none',0,3,5,'cfg_sha2',1000)")
        con.execute("INSERT INTO project_members VALUES ('proj1','human:owner','owner',1000,NULL)")
        con.execute("INSERT INTO project_members VALUES ('proj1','human:alice','member',1000,NULL)")
        con.execute("INSERT INTO project_members VALUES ('proj1','agent:grok','reviewer',1000,NULL)")
        con.execute("INSERT INTO project_members VALUES ('proj1','agent:astra','reviewer',1000,NULL)")
        con.execute("INSERT INTO project_members VALUES ('proj1','agent:claude','reviewer',1000,NULL)")
        con.execute("INSERT INTO project_members VALUES ('proj1','agent:qwen','member',1000,NULL)")
        con.execute("INSERT INTO project_members VALUES ('proj_local','human:owner','owner',1000,NULL)")
        con.execute("INSERT INTO project_members VALUES ('proj_local','agent:grok','reviewer',1000,NULL)")

    # #216: keep a valid target project so a foreign key or uniqueness error
    # cannot masquerade as last-owner enforcement.
    with con:
        con.execute("INSERT INTO projects VALUES ('dst','Target','/dst','loopback_only','none',1,1,1,'cfg',1)")
    for sql in (
        "UPDATE project_members SET project_id='dst' WHERE project_id='proj1' AND role='owner'",
        "UPDATE project_members SET role='member', project_id='dst' WHERE project_id='proj1' AND role='owner'",
        "INSERT OR REPLACE INTO project_members VALUES ('proj1','human:owner','member',2,NULL)",
        "UPDATE OR REPLACE project_members SET principal_id='human:owner' WHERE project_id='proj1' AND principal_id='human:alice'",
    ):
        try:
            con.execute(sql)
        except sqlite3.IntegrityError as err:
            assert err.sqlite_errorname == 'SQLITE_CONSTRAINT_TRIGGER', (sql, err)
        else:
            raise AssertionError(f"lost last owner via {sql}")
        assert con.execute("SELECT principal_id FROM project_members WHERE project_id='proj1' AND role='owner'").fetchall() == [('human:owner',)]
        assertions += 1
    con.execute("SAVEPOINT owner_move")
    con.execute("UPDATE project_members SET role='owner' WHERE principal_id='human:alice' AND project_id='proj1'")
    con.execute("UPDATE project_members SET project_id='dst' WHERE principal_id='human:owner' AND project_id='proj1'")
    assert con.execute("SELECT principal_id FROM project_members WHERE project_id='proj1' AND role='owner'").fetchall() == [('human:alice',)]
    con.execute("ROLLBACK TO owner_move")
    con.execute("RELEASE owner_move")
    con.execute("DELETE FROM projects WHERE id='dst'")
    assertions += 1

    expect_abort(
        con,
        "non-human cannot hold owner/admin role",
        "UPDATE project_members SET role = 'admin' WHERE project_id = 'proj1' AND principal_id = 'agent:grok'",
    )
    expect_abort(
        con,
        "demoting sole project owner rejected",
        "UPDATE project_members SET role = 'admin' WHERE project_id = 'proj1' AND principal_id = 'human:owner'",
    )
    assertions += 2

    with con:
        con.execute("INSERT INTO agent_profiles VALUES ('default',1,'Default','sys','profile_project','{}','[]',1000)")
        con.execute("INSERT INTO sessions VALUES ('sess1','proj1','shared_channel','human:owner','default',1,NULL,NULL,'Main Collab',1000,1000)")
        con.execute("INSERT INTO sessions VALUES ('sess2','proj1','shared_channel','human:owner','default',1,NULL,NULL,'Target Share',1000,1000)")
        con.execute("INSERT INTO sessions VALUES ('sess_loc','proj_local','personal_dm','human:owner','default',1,NULL,NULL,'Airgap DM',1000,1000)")

    expect_abort(
        con,
        "external_cloud ai_peer forbidden from workspace_worktree",
        "INSERT INTO space_members VALUES ('sess1','proj1','agent:grok','lead_editor','workspace_worktree',1,1000)",
    )
    expect_abort(
        con,
        "official_harness_acp ai_peer forbidden from workspace_worktree",
        "INSERT INTO space_members VALUES ('sess1','proj1','agent:claude','lead_editor','workspace_worktree',1,1000)",
    )
    expect_abort(
        con,
        "external_cloud ai_peer forbidden in loopback_only project space",
        "INSERT INTO space_members VALUES ('sess_loc','proj_local','agent:grok','reviewer','none',1,1000)",
    )
    expect_abort(
        con,
        "unaffiliated human forbidden from space_members",
        "INSERT INTO space_members VALUES ('sess1','proj1','human:outsider','observer','none',1,1000)",
    )
    assertions += 4

    with con:
        con.execute("INSERT INTO space_members VALUES ('sess1','proj1','agent:qwen','lead_editor','workspace_worktree',1,1000)")
        con.execute("INSERT INTO space_members VALUES ('sess1','proj1','human:owner','observer','none',1,1000)")
        con.execute("INSERT INTO space_members VALUES ('sess1','proj1','human:alice','observer','none',1,1000)")
        con.execute("INSERT INTO space_members VALUES ('sess1','proj1','agent:grok','reviewer','none',1,1000)")
        con.execute("INSERT INTO space_members VALUES ('sess1','proj1','agent:astra','reviewer','none',1,1000)")

    assertions += check_editor_vectors(con)
    assertions += check_round_vectors(con)

    # 3. Collab Chains, Budget Reservation Ceiling, Immutability of Collab Rounds & Model-Family Verdicts
    expect_abort(
        con,
        "collab_chains spent + reserved > budget rejected",
        "INSERT INTO collab_chains VALUES ('ch_over','sess1','proj1','parallel_review','agent:qwen','qwen',1,1,'HEAD',1,3,100000,60000,60000,NULL,1000,1000)",
    )
    with con:
        con.execute(
            "INSERT INTO collab_chains VALUES ('ch1','sess1','proj1','parallel_review','agent:qwen','qwen',1,1,'HEAD',1,3,1000000,200000,100000,NULL,1000,1000)"
        )
    expect_abort(
        con,
        "collab_rounds lead_model_family spoofing rejected",
        "INSERT INTO collab_rounds VALUES ('ch1',1,'sha_target_1','agent:qwen','gpt','[\"agent:grok\",\"agent:astra\"]',2,1000)",
    )
    with con:
        con.execute(
            "INSERT INTO collab_rounds VALUES ('ch1',1,'sha_target_1','agent:qwen','qwen','[\"agent:grok\",\"agent:astra\"]',2,1000)"
        )
    expect_abort(
        con,
        "collab_rounds UPDATE rejected by immutability trigger",
        "UPDATE collab_rounds SET min_distinct_families = 3 WHERE chain_id = 'ch1' AND round_no = 1",
    )
    expect_abort(
        con,
        "self-review by lead_principal_id rejected",
        "INSERT INTO review_verdicts VALUES ('v_self','ch1',1,'sha_target_1','agent:qwen','qwen',0,'approve',0,0,NULL,1010)",
    )
    expect_abort(
        con,
        "review_verdicts model_family spoofing rejected",
        "INSERT INTO review_verdicts VALUES ('v_spoof','ch1',1,'sha_target_1','agent:grok','claude',0,'approve',0,0,NULL,1010)",
    )
    expect_abort(
        con,
        "approve verdict with P0/P1 > 0 rejected",
        "INSERT INTO review_verdicts VALUES ('v_p0','ch1',1,'sha_target_1','agent:grok','grok',0,'approve',1,0,NULL,1010)",
    )
    with con:
        con.execute("INSERT INTO review_verdicts VALUES ('v1','ch1',1,'sha_target_1','agent:grok','grok',0,'approve',0,0,NULL,1010)")
        con.execute("INSERT INTO review_verdicts VALUES ('v2','ch1',1,'sha_target_1','agent:astra','gpt',0,'approve',0,0,NULL,1020)")
    assertions += 8

    # 4. Runs Monotonic Taint, Events Japanese Trigram FTS5, Topic Shares, Detach & Tombstone Scrubbing
    with con:
        con.execute(
            "INSERT INTO runs VALUES ('run1','sess1',NULL,'ch1','main','human:owner',NULL,NULL,'proj1',NULL,'idem1','req1','default',1,'{}',0,'none',0,'queued',NULL,500000,'/wt/1','{}',1000,1000,NULL)"
        )
        con.execute(
            "INSERT INTO runs VALUES ('run_alice','sess1',NULL,NULL,'main','human:alice',NULL,NULL,'proj1',NULL,'idem2','req2','default',1,'{}',0,'none',0,'queued',NULL,500000,'/wt/2','{}',1000,1000,NULL)"
        )
        con.execute("UPDATE runs SET tainted = 1, taint_class = 'repo_pinned' WHERE run_id = 'run1'")
        con.execute("UPDATE runs SET tainted = 1, taint_class = 'external' WHERE run_id = 'run1'")

    expect_abort(
        con,
        "runs.taint_class downgrade external -> repo_pinned rejected",
        "UPDATE runs SET taint_class = 'repo_pinned' WHERE run_id = 'run1'",
    )
    expect_abort(
        con,
        "runs.taint_class downgrade external -> none rejected",
        "UPDATE runs SET tainted = 0, taint_class = 'none' WHERE run_id = 'run1'",
    )
    assertions += 2

    with con:
        con.execute(
            "INSERT INTO events VALUES (1,'sess1','run1',NULL,1,'user_msg',NULL,'[]','日本語の設計書とLean4形式証明を同期する','none',1000)"
        )
        con.execute(
            "INSERT INTO events VALUES (2,'sess1','run1',NULL,2,'assistant_msg',NULL,'[]','完了しました','none',1010)"
        )
        con.execute(
            "INSERT INTO artifacts VALUES ('art1','proj1','run1','file','spec.md','text/markdown',120,'sha_art1',NULL,'a/spec.md','{}','ready',NULL,1005)"
        )
        con.execute("INSERT INTO topics VALUES ('top1','sess1','proj1','設計同期','local_auto',1010)")
        con.execute("INSERT INTO topic_shares VALUES ('sh1','proj1','sess1','top1','sess2','human:owner','snapshot_frozen',1,1020)")

    fts_rows = con.execute("SELECT rowid FROM events_fts WHERE events_fts MATCH '形式証明'").fetchall()
    assert len(fts_rows) == 1 and fts_rows[0][0] == 1, f"Japanese trigram FTS5 mismatch: {fts_rows}"

    expect_abort(
        con,
        "topic_share_item beyond frozen_max_event_id rejected",
        "INSERT INTO topic_share_items VALUES (1,'sh1','proj1',2,'完了しました',NULL,0)",
    )
    for text, artifact in (("sampletext", "NULL"), ("[deleted_by_author]", "'art1'")):
        expect_abort(con, "dirty tombstone insert",
                     f"INSERT INTO topic_share_items VALUES (1,'sh1','proj1',1,'{text}',{artifact},1)")
    with con:
        con.execute("INSERT INTO topic_share_items VALUES (1,'sh1','proj1',1,'日本語の設計書とLean4形式証明を同期する','art1',0)")
    for text in ("sampletext", "[deleted_by_author]"):
        expect_abort(con, "dirty first tombstone",
                     f"UPDATE topic_share_items SET excerpt_text='{text}', scrubbed_tombstone=1 WHERE item_id=1")
    expect_abort(con, "dirty first tombstone without attachment",
                 "UPDATE topic_share_items SET excerpt_text='sampletext',artifact_id=NULL,scrubbed_tombstone=1 WHERE item_id=1")
    assert con.execute("SELECT count(*) FROM topic_share_items_fts WHERE topic_share_items_fts MATCH 'sampletext'").fetchone() == (0,)
    assertions += 6
    with con:
        # Safe detach on topic & artifact deletion (Astra ②)
        con.execute("DELETE FROM topics WHERE topic_id = 'top1'")
        con.execute("DELETE FROM artifacts WHERE artifact_id = 'art1'")
    assert con.execute("SELECT source_topic_id FROM topic_shares WHERE share_id='sh1'").fetchone()[0] is None
    assert con.execute("SELECT artifact_id FROM topic_share_items WHERE item_id=1").fetchone()[0] is None

    # Author deletes event 1 -> automatic tombstone scrub + FTS purge + irreversible tombstone (J1 & Astra ②)
    with con:
        con.execute("DELETE FROM events WHERE event_id = 1")
    row_scrub = con.execute(
        "SELECT excerpt_text, scrubbed_tombstone FROM topic_share_items WHERE item_id = 1"
    ).fetchone()
    assert row_scrub == ("[deleted_by_author]", 1), f"Tombstone scrub failed: {row_scrub}"
    assert con.execute("SELECT count(*) FROM topic_share_items_fts WHERE topic_share_items_fts MATCH '形式証明'").fetchone()[0] == 0
    expect_abort(
        con,
        "restoring scrubbed_tombstone rejected",
        "UPDATE topic_share_items SET scrubbed_tombstone = 0, excerpt_text = 'restored' WHERE item_id = 1",
    )
    expect_abort(con, "excerpt-only tombstone rewrite",
                 "UPDATE topic_share_items SET excerpt_text='形式証明' WHERE item_id=1")
    assert con.execute("SELECT excerpt_text, scrubbed_tombstone FROM topic_share_items WHERE item_id=1").fetchone() == row_scrub
    assert con.execute("SELECT count(*) FROM topic_share_items_fts WHERE topic_share_items_fts MATCH '形式証明'").fetchone()[0] == 0
    assertions += 8

    # 5. Outbox 2-Axis Egress, Official ACP Owner-Run Guard, Consent Revocation & Project Egress Downgrade
    expect_abort(
        con,
        "official_harness_acp peer_dispatch from another user's run (pooling) rejected",
        "INSERT INTO external_effects VALUES ('eff_acp_pool','proj1','run_alice','run_alice','sess1','c_claude','peer_dispatch','agent:claude','ik_acp1','sha_req','{\"p\":1}',NULL,NULL,NULL,NULL,'prepared',1030)",
    )
    expect_abort(
        con,
        "official_harness_acp peer_dispatch with NULL run_id rejected",
        "INSERT INTO external_effects VALUES ('eff_acp_null','proj1',NULL,'run_none','sess1','c_claude','peer_dispatch','agent:claude','ik_acp2','sha_req','{\"p\":1}',NULL,NULL,NULL,NULL,'prepared',1030)",
    )
    expect_abort(
        con,
        "external-tainted peer_dispatch without approval_id rejected (#95)",
        "INSERT INTO external_effects VALUES ('eff_acp_tainted','proj1','run1','run1','sess1','c_claude','peer_dispatch','agent:claude','ik_acp3t','sha_req','{\"p\":1}',NULL,NULL,NULL,NULL,'prepared',1030)",
    )
    with con:
        con.execute(
            "INSERT INTO runs(run_id, session_id, requester_principal_id, billing_project_id, idempotency_key, request_sha256, profile_id, profile_version, tainted, taint_class, status, started_at) VALUES ('run_owner_clean','sess1','human:owner','proj1','idem_oc','sha_oc','default',1,0,'none','queued',1030)"
        )
        con.execute(
            "INSERT INTO external_effects VALUES ('eff_acp_ok','proj1','run_owner_clean','run_owner_clean','sess1','c_claude','peer_dispatch','agent:claude','ik_acp3','sha_req','{\"secret\":\"payload\"}',NULL,NULL,NULL,NULL,'prepared',1030)"
        )
        # Alice revokes consent_external_ai -> prepared peer_dispatch immediately canceled & payload wiped!
        con.execute("UPDATE space_members SET consent_external_ai = 0 WHERE session_id = 'sess1' AND principal_id = 'human:alice'")
    eff_state = con.execute(
        "SELECT status, durable_payload_json FROM external_effects WHERE effect_id = 'eff_acp_ok'"
    ).fetchone()
    assert eff_state == ("canceled_before_dispatch", None), f"Consent revocation did not cancel/wipe Outbox: {eff_state}"
    assertions += 4

    # #162. No settlement or partial update may change a peer binding.
    with con:
        con.execute("INSERT INTO external_effects VALUES ('locked','proj1','run_owner_clean','run_owner_clean','sess1','c_claude','peer_dispatch','agent:claude','locked','request',NULL,NULL,NULL,NULL,NULL,'prepared',1030)")
        con.execute("UPDATE external_effects SET status='dispatched_unknown' WHERE effect_id='locked'")
    for column, value in (("project_id","other"), ("target_kind","webhook_send"), ("target_ref","other"),
                          ("connector_id",None), ("run_id",None), ("run_id_audit","other"), ("canonical_req_sha256","other")):
        expect_abort(con, "immutable peer " + column, f"UPDATE external_effects SET {column}=? WHERE effect_id='locked'", (value,))
        assertions += 1
    with con:
        con.execute("UPDATE peer_connectors SET enabled=0 WHERE connector_id='c_claude'")
        con.execute("UPDATE external_effects SET status='confirmed' WHERE effect_id='locked'")
        con.execute("UPDATE peer_connectors SET enabled=1 WHERE connector_id='c_claude'")
    assert con.execute("SELECT status FROM external_effects WHERE effect_id='locked'").fetchone() == ("confirmed",)
    assertions += 1

    # 6. MIOU stdio MCP SHA-256 Pinning & Owner Playbooks Guard
    expect_abort(
        con,
        "stdio MCP server without artifact_sha256 rejected",
        "INSERT INTO mcp_servers VALUES ('mcp_bad','stdio','[\"npx\",\"bad\"]','other','npm:bad',NULL,'human:owner','quarantined',1000)",
    )
    with con:
        con.execute(
            "INSERT INTO mcp_servers VALUES ('mcp_ok','stdio','[\"/bin/mcp-git\"]','owner_built','git:local','sha256_pinned_bin','human:owner','enabled',1000)"
        )
    expect_abort(
        con,
        "owner_playbooks >= 2500 without require_biometric=1 rejected",
        "INSERT INTO owner_playbooks VALUES ('pb_bad','proj1','human:owner','ship it','{}',5000,0,0,1000)",
    )
    assertions += 2

    # 7. Paired Biometric Devices, 1-Time Approval Challenges, Trust-Core Visual Diff & Delegated Policy
    expect_abort(
        con,
        "biometric_wearable claiming visual_diff_capable=1 rejected",
        "INSERT INTO paired_devices VALUES ('dev_spoof','human:owner','biometric_wearable','Charm','pem',1,1,0,'active',1000,NULL)",
    )
    with con:
        con.execute("INSERT INTO paired_devices VALUES ('dev_phone','human:owner','smartphone_pwa','iPhone FaceID','pem_phone',1,1,0,'active',1000,NULL)")
        con.execute("INSERT INTO paired_devices VALUES ('dev_charm','human:owner','biometric_wearable','Finger Charm','pem_charm',1,0,0,'active',1000,NULL)")
        con.execute("INSERT INTO paired_devices VALUES ('dev_cli','human:owner','desktop_cli','Laptop CLI','pem_cli',0,1,0,'active',1000,NULL)")
        con.execute("INSERT INTO paired_devices VALUES ('dev_rev','human:owner','desktop_cli','Revoked CLI','pem_rev',0,1,0,'active',1000,NULL)")
        con.execute("UPDATE paired_devices SET status='revoked', revoked_at=1001 WHERE device_id='dev_rev'")
    expect_abort(
        con,
        "paired_devices revoked -> active un-revocation rejected (#151)",
        "UPDATE paired_devices SET status='active', revoked_at=NULL WHERE device_id='dev_rev'",
    )

    # Trust core override requires visual_diff_capable=1 + hardware_biometric_visual_diff + 1-time challenge bound to target_approval_id & summary_sha256
    with con:
        con.execute(
            "INSERT INTO approval_challenges VALUES ('ch_tc_charm','ap_tc','proj1','dev_charm','trust_core_override','ci/trust_core.paths','args_tc','sum_tc',1000,1300,NULL)"
        )
        con.execute(
            "INSERT INTO approval_challenges VALUES ('ch_tc_phone','ap_tc','proj1','dev_phone','trust_core_override','ci/trust_core.paths','args_tc','sum_tc',1000,1300,NULL)"
        )
        con.execute(
            "INSERT INTO approval_challenges VALUES ('ch_tc_other','ap_other','proj1','dev_phone','trust_core_override','ci/trust_core.paths','args_tc','sum_tc',1000,1300,NULL)"
        )
        con.execute(
            "INSERT INTO approvals VALUES ('ap_tc','proj1','run1','run1',NULL,'human:owner','owner','trust_core_override','interactive',NULL,NULL,'edit','destructive','ext','ci/trust_core.paths','args_tc','diff','sum_tc',9500,1900,3600,'pending',NULL,NULL,NULL,NULL,NULL,NULL,NULL)"
        )

    expect_abort(
        con,
        "destructive approval with risk_score_bps < 7500 rejected",
        "INSERT INTO approvals VALUES ('ap_low_dest','proj1','run1','run1',NULL,'human:owner','owner','tool_call','interactive',NULL,NULL,'rm','destructive','ext','/tmp/x','args_d','rm','sum_d',100,1900,3600,'pending',NULL,NULL,NULL,NULL,NULL,NULL,NULL)",
    )
    expect_abort(
        con,
        "challenge issued for ap_other cannot approve ap_tc",
        "UPDATE approvals SET status='approved', approved_via_device_id='dev_phone', challenge_id='ch_tc_other', assurance_proof_sha256='0123456789abcdef0123', auth_assurance='hardware_biometric_visual_diff', decided_by_principal='human:owner', decided_at=1100 WHERE approval_id='ap_tc'",
    )
    expect_abort(
        con,
        "approval decided after idle_expires_at rejected even before hard_expires_at",
        "UPDATE approvals SET status='approved', approved_via_device_id='dev_phone', challenge_id='ch_tc_phone', assurance_proof_sha256='0123456789abcdef0123', auth_assurance='hardware_biometric_visual_diff', decided_by_principal='human:owner', decided_at=2500 WHERE approval_id='ap_tc'",
    )
    expect_abort(
        con,
        "trust_core_override via non-visual wearable rejected",
        "UPDATE approvals SET status='approved', approved_via_device_id='dev_charm', challenge_id='ch_tc_charm', assurance_proof_sha256='0123456789abcdef0123', auth_assurance='hardware_biometric_visual_diff', decided_by_principal='human:owner', decided_at=1100 WHERE approval_id='ap_tc'",
    )
    expect_abort(
        con,
        "high-risk approval with session_token or device_key rejected",
        "UPDATE approvals SET status='approved', approved_via_device_id='dev_phone', challenge_id='ch_tc_phone', assurance_proof_sha256='0123456789abcdef0123', auth_assurance='device_key', decided_by_principal='human:owner', decided_at=1100 WHERE approval_id='ap_tc'",
    )
    expect_abort(
        con,
        "unaffiliated human outsider approval rejected",
        "UPDATE approvals SET status='approved', approved_via_device_id='dev_phone', challenge_id='ch_tc_phone', assurance_proof_sha256='0123456789abcdef0123', auth_assurance='hardware_biometric_visual_diff', decided_by_principal='human:outsider', decided_at=1100 WHERE approval_id='ap_tc'",
    )
    with con:
        con.execute(
            "UPDATE approvals SET status='approved', approved_via_device_id='dev_phone', challenge_id='ch_tc_phone', assurance_proof_sha256='webauthn_uv_proof_sha256_ok', auth_assurance='hardware_biometric_visual_diff', decided_by_principal='human:owner', decided_at=1100 WHERE approval_id='ap_tc'"
        )
    assert con.execute("SELECT consumed_by_approval_id FROM approval_challenges WHERE challenge_id='ch_tc_phone'").fetchone()[0] == "ap_tc"

    # Delegated merge_policy cannot approve external-tainted scm_release!
    with con:
        con.execute(
            "INSERT INTO merge_policies VALUES ('mp1','proj1','[\"internal/**\"]',0,300,'merge_and_release','0.9.5',2,'human:owner',0,1000,100000)"
        )
    expect_abort(
        con,
        "delegated_policy scm_release on external-tainted run1 rejected",
        "INSERT INTO approvals VALUES ('ap_rel_deleg_bad','proj1','run1','run1',NULL,'human:owner','owner','scm_release','delegated_policy','mp1',NULL,'release','write_external','ext','tag:v0.9.5','args_rel','rel','sum_rel',7500,2000,5000,'approved',NULL,NULL,NULL,'delegated_policy','human:owner',1150,NULL)",
    )

    # Approve scm_merge (bound to exact target_ref@head_sha = 'main@commit_abc') and scm_release interactively
    with con:
        con.execute(
            "INSERT INTO approval_challenges VALUES ('ch_mrg','ap_mrg','proj1','dev_charm','scm_merge','pr:42','main@commit_abc','sum_mrg',1100,1500,NULL)"
        )
        con.execute(
            "INSERT INTO approvals VALUES ('ap_mrg','proj1','run1','run1',NULL,'human:owner','owner','scm_merge','interactive',NULL,NULL,'merge','write_external','ext','pr:42','main@commit_abc','merge pr 42','sum_mrg',7500,9999999998,9999999999,'pending',NULL,NULL,NULL,NULL,NULL,NULL,NULL)"
        )
        con.execute("UPDATE approvals SET status='approved',approved_via_device_id='dev_charm',challenge_id='ch_mrg',assurance_proof_sha256='biometric_sig_merge_sha256',auth_assurance='hardware_biometric',decided_by_principal='human:owner',decided_at=1200 WHERE approval_id='ap_mrg'")
        con.execute(
            "INSERT INTO approval_challenges VALUES ('ch_rel','ap_rel','proj1','dev_charm','scm_release','tag:v0.9.5','args_rel','sum_rel',1100,1500,NULL)"
        )
        con.execute(
            "INSERT INTO approvals VALUES ('ap_rel','proj1','run1','run1',NULL,'human:owner','owner','scm_release','interactive',NULL,NULL,'release','write_external','ext','tag:v0.9.5','args_rel','release v0.9.5','sum_rel',7500,9999999998,9999999999,'pending',NULL,NULL,NULL,NULL,NULL,NULL,NULL)"
        )
        con.execute("UPDATE approvals SET status='approved',approved_via_device_id='dev_charm',challenge_id='ch_rel',assurance_proof_sha256='biometric_sig_release_sha256',auth_assurance='hardware_biometric',decided_by_principal='human:owner',decided_at=1210 WHERE approval_id='ap_rel'")
    assertions += 10

    # 8. Merge Queue Guard (bound to pr_ref + target_ref@head_sha) & 5-Target Release Lineage + Post-Release Auto-Yank
    expect_abort(
        con,
        "merge_queue status=merged without approved scm_merge for pr:999 rejected",
        "INSERT INTO merge_queue VALUES ('proj1','main',1,'pr:999','sha999','merged',1220)",
    )
    expect_abort(
        con,
        "merge_queue status=merged with unapproved head_sha on approved pr:42 rejected",
        "INSERT INTO merge_queue VALUES ('proj1','main',1,'pr:42','unapproved_head_sha','merged',1220)",
    )
    expect_abort(
        con,
        "merge_queue status=merged with unapproved target_ref on approved pr:42 rejected",
        "INSERT INTO merge_queue VALUES ('proj1','release-branch',1,'pr:42','commit_abc','merged',1220)",
    )
    with con:
        con.execute("INSERT INTO merge_queue VALUES ('proj1','main',1,'pr:42','commit_abc','merged',1220)")
    expect_abort(
        con,
        "mutating head_sha of already-merged merge_queue row rejected",
        "UPDATE merge_queue SET head_sha='post_merge_rewrite' WHERE project_id='proj1' AND target_ref='main' AND position=1",
    )
    assertions += 3
    with con:
        con.execute(
            "INSERT INTO release_ledgers VALUES ('rel_095','proj1','v0.9.5','#42','task_sha','ch1','0.9.5','{\"g0\":\"passed\",\"g1\":\"passed\",\"g2\":\"passed\",\"g3\":\"passed\"}','commit_abc','commit_abc','commit_abc','tree_abc','{\"go\":\"1.27.3\"}','{}','ap_rel','smoke_verifying','pending',NULL,NULL,NULL)"
        )

    expect_abort(
        con,
        "publishing release before 5 smoke_verified Tier-1 assets rejected",
        "UPDATE release_ledgers SET release_stage='published', post_release_smoke_status='passed', published_at=1300 WHERE release_id='rel_095'",
    )
    expect_abort(
        con,
        "Tier-1 binary > 30 MiB rejected",
        "INSERT INTO release_asset_receipts VALUES ('rel_095','darwin/arm64','sha_big',35000000,'smoke_verified',1250)",
    )

    for platform in ("darwin/arm64", "windows/arm64", "windows/amd64", "linux/arm64", "linux/amd64"):
        with con:
            con.execute(
                "INSERT INTO release_asset_receipts VALUES ('rel_095',?,?,18500000,'smoke_verified',1260)",
                (platform, f"sha_{platform}"),
            )

    assertions += check_publication_history(con)
    with con:
        con.execute(
            "UPDATE release_ledgers SET release_stage='published', post_release_smoke_status='passed', post_release_smoke_at=1290, published_at=1300 WHERE release_id='rel_095'"
        )

    expect_abort(
        con,
        "mutating release_asset_receipts after published rejected",
        "UPDATE release_asset_receipts SET asset_sha256='tampered' WHERE release_id='rel_095' AND target_platform='darwin/arm64'",
    )
    expect_abort(
        con,
        "deleting release_asset_receipts after published rejected",
        "DELETE FROM release_asset_receipts WHERE release_id='rel_095' AND target_platform='darwin/arm64'",
    )

    assertions += check_recheck_vectors(con)
    # Failed post-release recheck automatically transitions release_ledgers to yanked!
    with con:
        con.execute(
            "INSERT INTO release_rechecks VALUES ('rc1','rel_095','linux/amd64','sha_bad','hash_mismatch',1400)"
        )
    rel_state = con.execute(
        "SELECT release_stage, post_release_smoke_status FROM release_ledgers WHERE release_id='rel_095'"
    ).fetchone()
    assert rel_state == ("yanked", "yanked"), f"Expected auto-yank ('yanked','yanked'), got {rel_state}"

    # Deleting old runs preserves approvals.run_id_audit & release_ledgers FK lineage!
    with con:
        con.execute("DELETE FROM runs WHERE run_id = 'run1'")
    appr_row = con.execute(
        "SELECT run_id, run_id_audit FROM approvals WHERE approval_id = 'ap_rel'"
    ).fetchone()
    assert appr_row == (None, "run1"), f"Expected (None, 'run1') after run deletion, got {appr_row}"
    assertions += 7

    # 8. Keyset Cursor Pagination Equivalence vs Lean Oracle (ties, NULLs, partial index, #175)
    import subprocess
    oracle_bin = ROOT / "spec/.lake/build/bin/leanrein-oracle"
    if oracle_bin.is_file():
        con_ks = sqlite3.connect(":memory:")
        con_ks.executescript(SCHEMA_SQL.read_text(encoding="utf-8"))
        with con_ks:
            con_ks.execute("INSERT INTO principals VALUES ('human:owner','human','Owner',NULL,'loopback',1)")
            con_ks.execute("INSERT INTO projects VALUES ('pk','pk','/tmp/pk','loopback_only','none',1000,3,5,'cfg',1)")
            con_ks.execute("INSERT INTO agent_profiles VALUES ('default',1,'Default','sys','profile_project','{}','[]',1)")
            # Insert tied timestamps + NULL optional columns (parent_session_id/title edge) + partial index rows
            ks_rows = [
                (500, "s01"), (500, "s02"), (500, "s03"), (500, "s04"),
                (400, "s05"), (400, "s06"), (300, "s07"), (200, "s08"),
                (200, "s09"), (200, "s10"), (100, "s11"),
            ]
            for ts, sid in ks_rows:
                con_ks.execute(
                    "INSERT INTO sessions(id,project_id,space_kind,owner_principal_id,profile_id,profile_version,parent_session_id,title,created_at,updated_at) "
                    "VALUES (?,'pk','personal_dm','human:owner','default',1,NULL,?,1,?)",
                    (sid, sid, ts),
                )
        oracle_in_lines = []
        sqlite_results = []
        row_spec = ",".join(f"{ts}:{sid}" for ts, sid in ks_rows)
        for lim in (1, 2, 3, 5, 11, 20):
            oracle_in_lines.append(f"{lim}|{row_spec}")
            collected = []
            cursor = None
            while True:
                if cursor is None:
                    page = con_ks.execute(
                        "SELECT updated_at, id FROM sessions WHERE project_id='pk' ORDER BY updated_at DESC, id ASC LIMIT ?",
                        (lim + 1,),
                    ).fetchall()
                else:
                    page = con_ks.execute(
                        "SELECT updated_at, id FROM sessions WHERE project_id='pk' AND (updated_at < ? OR (updated_at = ? AND id > ?)) ORDER BY updated_at DESC, id ASC LIMIT ?",
                        (cursor[0], cursor[0], cursor[1], lim + 1),
                    ).fetchall()
                has_more = len(page) > lim
                if has_more:
                    page = page[:lim]
                collected.extend(page)
                if not has_more or not page:
                    break
                cursor = page[-1]
            sqlite_results.append(",".join(f"{ts}:{sid}" for ts, sid in collected))
        # Also verify NOT INDEXED equivalence (partial/covering index parity)
        full_idx = con_ks.execute("SELECT updated_at, id FROM sessions WHERE project_id='pk' ORDER BY updated_at DESC, id ASC").fetchall()
        full_scan = con_ks.execute("SELECT updated_at, id FROM sessions NOT INDEXED WHERE project_id='pk' ORDER BY updated_at DESC, id ASC").fetchall()
        assert full_idx == full_scan, f"Keyset index vs NOT INDEXED mismatch: {full_idx} vs {full_scan}"
        con_ks.close()
        out_ks = subprocess.check_output(
            [str(oracle_bin), "rel-keyset-batch"],
            input="\n".join(oracle_in_lines) + "\n",
            text=True,
        ).strip().splitlines()
        assert out_ks == sqlite_results, f"Keyset SQLite vs Lean rel-keyset-batch mismatch: {sqlite_results} vs {out_ks}"
        assertions += len(sqlite_results) + 1

    print(
        f"[Gate 3] OK: db/schema.sql verified ({reg_tables} regular tables, {tot_tables} sqlite_master tables, {triggers} triggers, {assertions} adversarial & lineage assertions passed)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
