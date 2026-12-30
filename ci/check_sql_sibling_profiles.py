#!/usr/bin/env python3
"""Project Lean SQL profiles onto literal SQL families and exercise their shared guards."""
from __future__ import annotations

import argparse
import collections
import contextlib
import pathlib
import re
import sqlite3
import statistics
import subprocess
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
ORACLE = ROOT / "spec/.lake/build/bin/leanrein-oracle"
SCHEMA = (ROOT / "db/schema.sql").read_text()
INSERT = """INSERT INTO usage_ledger(reservation_id,run_id_audit,accounting_day_utc,
 pricing_version,endpoint_id,model,created_at,state,reserved_micro_usd,settled_micro_usd)
 VALUES ('r','a','2026-12-21','v','e','m',0,?,?,?)"""
ROUTES = ("INSERT", "UPDATE", "amount", "UPSERT")


def oracle(mode):
    return subprocess.check_output([ORACLE, mode], text=True).splitlines()


def literals():
    paths = [*sorted((ROOT / "internal/store").rglob("*.go")),
             ROOT / "internal/session/session.go", ROOT / "internal/api/sessions_runs.go"]
    token = re.compile(r'//[^\n]*|/\*.*?\*/|`[^`]*`|"(?:\\.|[^"\\])*"', re.S)
    for path in paths:
        if path.name.endswith("_test.go"):
            continue
        source = path.read_text()
        for match in token.finditer(source):
            raw = match.group()
            if raw.startswith("/"):
                continue
            sql = raw[1:-1] if raw.startswith("`") else raw[1:-1].replace(r'\"', '"')
            yield f"{path.name}:{source.count(chr(10), 0, match.start())+1}", sql


def inventory(schema, sources, profiles):
    groups = collections.defaultdict(set)
    sources = [*sources, ("schema", re.sub(r"--[^\n]*", "", schema))]
    for loc, source in sources:
        for statement in source.split(";"):
            sql = " ".join(statement.lower().replace('"', '').replace("`", "").split())
            for name, table, ops, cols, validation in profiles:
                columns = tuple(c for c in cols.split(",") if re.search(rf"\b{c}\b", sql))
                for m in re.finditer(rf"\b(insert(?: or \w+)? into|replace into|update(?: or \w+)?|delete from|from|join) (?:main\.)?{table}\b", sql):
                    verb = m[1].split()[0]
                    op = {"from": "SELECT", "join": "SELECT", "replace": "UPSERT"}.get(verb, verb.upper())
                    if op == "INSERT" and ("on conflict" in sql or "or replace" in sql):
                        op = "UPSERT"
                    if op not in ops.split(",") or (op == "SELECT" and not columns):
                        continue
                    if validation == "preserve-empty-id":
                        # Projection-only COALESCE in the session index is permitted.
                        if re.search(r"(?:nullif|trim)\(\s*(?:\w+\.)?parent_session_id|parent_session_id\s*(?:!=|<>|=)\s*''|(?:where|on|and) [^;]*?coalesce\((?:\w+\.)?parent_session_id", sql):
                            raise ValueError(f"{loc} collapses empty and NULL parents")
                    groups[name, table, op, columns, validation].add(loc)
    if {k[0] for k in groups} != {p[0] for p in profiles}:
        raise ValueError("profile with no production SQL siblings")
    return groups


def compiled_guards(schema, sources, groups):
    """Ask SQLite which trigger programs it compiled for each production write."""
    statements = dict(sources)
    checked = set()
    expected = {
        ("usage_ledger", "INSERT"): {"usage_ledger_joint_invariant_guard_ins"},
        ("usage_ledger", "UPDATE"): {"usage_ledger_joint_invariant_guard"},
        ("topic_share_items", "INSERT"): {"topic_share_item_bounds_ins", "topic_share_items_ai"},
        ("topic_share_items", "UPDATE"): {"topic_share_item_bounds_upd", "topic_share_items_au"},
        ("topic_share_items", "DELETE"): {"topic_share_items_ad"},
    }
    with contextlib.closing(sqlite3.connect(":memory:")) as con:
        con.executescript(schema)
        for (_, table, op, cols, _), locations in groups.items():
            if table == "sessions":
                continue  # ancestry predicates are checked on the actual production CTE
            operations = ("INSERT", "UPDATE") if op == "UPSERT" else (op,)
            required = set().union(*(expected[table, kind] for kind in operations))
            if table == "usage_ledger" and "UPDATE" in operations and "state" in cols:
                required.add("usage_ledger_state_fsm_guard")
            for loc in locations - {"schema"}:
                sql = statements[loc]
                rows = con.execute("EXPLAIN " + sql, [None] * sql.count("?"))
                triggers = {r[5].removeprefix("-- TRIGGER ") for r in rows if r[1] == "Init" and r[5]}
                if missing := required - triggers:
                    raise ValueError(f"{loc} {op} missing guards {sorted(missing)}")
                checked.add(loc)
    if not checked:
        raise ValueError("no production writes checked")
    return len(checked)


def rollback_probe(con):
    # RAISE(FAIL) leaves the first row changed, RAISE(ROLLBACK) loses the marker.
    con.execute("SAVEPOINT multi")
    con.execute("INSERT INTO snapshot_locks VALUES ('before',1)")
    con.execute(INSERT, ("reserved", 2, 0))
    con.execute(INSERT.replace("'r'", "'second'"), ("reserved", 0, 0))
    try:
        con.execute("UPDATE usage_ledger SET state='settled',settled_micro_usd=1")
    except sqlite3.IntegrityError as err:
        if "usage_ledger joint invariant" not in str(err):
            raise
    else:
        raise ValueError("invalid batch accepted")
    if con.execute("SELECT sum(settled_micro_usd) FROM usage_ledger").fetchone() != (0,):
        raise ValueError("wrong statement rollback scope")
    con.execute("ROLLBACK TO multi")
    con.execute("RELEASE multi")


def matrix(con, rows):
    outcomes = {}
    for route in ROUTES:
        actual = []
        for state, cap, paid, _ in rows:
            con.execute("SAVEPOINT scenario")
            con.execute("INSERT INTO snapshot_locks VALUES ('before',1)")
            if route != "INSERT":
                seed = state if route == "amount" else "reserved"
                # Seed a valid terminal charge for the same-state no-op. A change to
                # an already paid amount is exercised separately below.
                initial = cap if seed == "settled_uncancelable_unknown" else min(paid, cap) if seed == "settled" else 0
                con.execute(INSERT, (seed, cap, initial))
            before = con.execute("SELECT state,reserved_micro_usd,settled_micro_usd FROM usage_ledger").fetchall()
            try:
                if route == "INSERT":
                    con.execute(INSERT, (state, cap, paid))
                elif route == "UPDATE":
                    con.execute("UPDATE usage_ledger SET state=?,settled_micro_usd=?", (state, paid))
                elif route == "amount":
                    con.execute("UPDATE usage_ledger SET settled_micro_usd=?", (paid,))
                else:
                    # The incoming row is valid. Only the UPDATE arm sees the candidate.
                    con.execute(INSERT + " ON CONFLICT(reservation_id) DO UPDATE SET state=?,settled_micro_usd=?",
                                ("reserved", cap, 0, state, paid))
                accepted = True
            except sqlite3.IntegrityError as err:
                if "usage_ledger joint invariant" not in str(err):
                    raise
                accepted = False
            after = con.execute("SELECT state,reserved_micro_usd,settled_micro_usd FROM usage_ledger").fetchall()
            if after != ([(state, cap, paid)] if accepted else before) or not con.execute("SELECT 1 FROM snapshot_locks").fetchone():
                raise ValueError(f"{route} wrong rollback scope")
            con.execute("ROLLBACK TO scenario")
            con.execute("RELEASE scenario")
            actual.append(accepted)
        outcomes[route] = actual
    return outcomes


def shares(con, cte):
    con.executescript("""
    INSERT INTO principals VALUES ('o','human','owner',NULL,'loopback',1);
    INSERT INTO projects VALUES ('p','p','workspace','cloud_allowed','standard',10,3,5,'cfg',1);
    INSERT INTO agent_profiles VALUES ('default',1,'d','s','profile_project','{}','[]',1);
    INSERT INTO sessions(id,project_id,owner_principal_id,title,created_at,updated_at)
      VALUES ('','p','o','parent',1,1),('c','p','o','child',1,1);
    INSERT INTO events(event_id,session_id,kind,parts_json,created_at) VALUES(1,'','user_msg','[]',1);
    INSERT INTO topic_shares(share_id,project_id,source_session_id,target_session_id,shared_by,frozen_max_event_id,created_at)
      VALUES ('sh','p','','c','o',1,1);
    """)
    for parent, count in ((None, 1), ("", 2)):
        con.execute("UPDATE sessions SET parent_session_id=?,forked_at_event_id=1 WHERE id='c'", (parent,))
        if con.execute(cte + " SELECT count(*) FROM anc", ("c",)).fetchone() != (count,):
            raise ValueError("production ancestry loses empty id")
    insert = "INSERT INTO topic_share_items VALUES(1,'sh','p',1,'privateexcerpt',NULL,0)"
    update = "UPDATE topic_share_items SET scrubbed_tombstone=1"
    query = "SELECT count(*) FROM topic_share_items_fts WHERE topic_share_items_fts MATCH 'privateexcerpt'"

    def reject(q):
        try:
            con.execute(q)
        except sqlite3.IntegrityError as e:
            if "topic_share_item" in str(e):
                return
            raise
        raise ValueError("unscrubbed share accepted")

    reject(insert.replace("NULL,0", "NULL,1"))
    con.execute(insert)
    reject(update)
    reject(insert + " ON CONFLICT(item_id) DO UPDATE SET scrubbed_tombstone=1")
    if con.execute(query).fetchone() != (1,):
        raise ValueError("missing live text")
    con.execute(update + ", excerpt_text='[deleted_by_author]'")
    reject("UPDATE topic_share_items SET excerpt_text='privateexcerpt'")
    if con.execute(query).fetchone() != (0,):
        raise ValueError("stale text after scrub")
    con.execute("DELETE FROM topic_share_items")
    con.execute(insert)
    con.execute("DELETE FROM events")
    if con.execute("SELECT excerpt_text,scrubbed_tombstone FROM topic_share_items").fetchone() != ("[deleted_by_author]", 1):
        raise ValueError("event deletion failed to scrub share")
    if con.execute(query).fetchone() != (0,):
        raise ValueError("stale text after event deletion")
    con.execute("DELETE FROM topic_share_items")
    con.execute("INSERT INTO events(event_id,session_id,kind,parts_json,created_at) VALUES(1,'','user_msg','[]',1)")
    con.execute(insert)
    con.execute("DELETE FROM topic_share_items")
    if con.execute(query).fetchone() != (0,):
        raise ValueError("stale text after delete")


def run(schema, cte, rows, *, check_abort=True):
    with contextlib.closing(sqlite3.connect(":memory:", isolation_level=None)) as con:
        con.execute("PRAGMA foreign_keys=ON")
        con.executescript(schema)
        result = matrix(con, rows)
        if check_abort:
            rollback_probe(con)
        shares(con, cte)
        return result


def hold_updates(schema, vectors):
    """#255: run both UPDATE shapes and the conflict arm against a real existing hold."""
    mismatches = []
    with contextlib.closing(sqlite3.connect(":memory:", isolation_level=None)) as con:
        con.executescript(schema)
        for mode, amount, expected in vectors:
            con.execute("SAVEPOINT hold")
            seed = ("reserved", 2, 0) if mode == "reserved" else ("settled_uncancelable_unknown", 2, 2)
            con.execute(INSERT, seed)
            change = "reserved_micro_usd=?, settled_micro_usd=?"
            prefix = "UPDATE usage_ledger SET "
            if mode == "reserved":
                change += ", state='settled_uncancelable_unknown'"
            elif mode == "upsert":
                prefix = INSERT.replace("?,?,?", "'reserved',2,0") + " ON CONFLICT(reservation_id) DO UPDATE SET "
            try:
                con.execute(prefix + change, (amount, amount))
                ok = True
            except sqlite3.IntegrityError as exc:
                if "usage_ledger joint invariant" not in str(exc):
                    raise
                ok = False
            after = con.execute("SELECT state,reserved_micro_usd,settled_micro_usd FROM usage_ledger").fetchall()
            assert after == ([("settled_uncancelable_unknown", amount, amount)] if ok else [seed])
            if ok != expected:
                mismatches.append((mode, amount))
            con.execute("ROLLBACK TO hold")
            con.execute("RELEASE hold")
    return mismatches


def check_holds(schema, mutate=False):
    vectors = [(mode, int(amount), ok == "true") for mode, amount, ok in
               (line.split("|") for line in oracle("hold-updates"))]
    assert len(set(vectors)) == 12 and sum(v[2] for v in vectors) == 3
    assert not hold_updates(schema, vectors)
    if mutate:
        clause = "NEW.reserved_micro_usd != OLD.reserved_micro_usd"
        assert schema.count(clause) == 1
        for condition, modes in [
            ("0", {"reserved", "settled_uncancelable_unknown", "upsert"}),
            ("OLD.state != 'reserved'", {"reserved"}),
            ("OLD.state = 'reserved'", {"settled_uncancelable_unknown", "upsert"}),
        ]:
            weakened = schema.replace(clause, f"({condition} AND {clause})")
            assert set(hold_updates(weakened, vectors)) == {(m, a) for m in modes for a in (0, 1, 3)}
        print("[Gate 3] #255 reservation guard mutants killed: 9/3/6 divergences")


def self_test(cte, rows, expected):
    for state in ("reserved", "settled_uncancelable_unknown"):
        clause = next(line for line in SCHEMA.splitlines() if line.startswith(f"  OR (NEW.state = '{state}' AND NEW.settled_micro_usd !="))
        assert SCHEMA.count(clause) == 2
        for which in ("update", "insert", "both"):
            parts = SCHEMA.split(clause)
            mutant = parts[0] + (clause if which == "insert" else "") + parts[1] + (clause if which == "update" else "") + parts[2]
            for route, values in run(mutant, cte, rows, check_abort=False).items():
                affected = which == "both" or (which == "insert") == (route == "INSERT")
                diff = [r for r, a, b in zip(rows, values, expected) if a != b]
                assert len(diff) == (3 if affected else 0) and all(r[0] == state and not r[3] for r in diff), (state, which, route, diff)
    mutants = [
        (SCHEMA.replace("RAISE(ABORT, 'usage_ledger joint", "RAISE(FAIL, 'usage_ledger joint"), cte),
        (SCHEMA, cte.replace("s.parent_session_id IS NOT NULL", "s.parent_session_id <> ''")),
        (SCHEMA.replace("NEW.scrubbed_tombstone = 1 OR OLD.scrubbed_tombstone", "0 OR OLD.scrubbed_tombstone"), cte),
        (SCHEMA.replace("RAISE(ABORT, 'usage_ledger joint", "RAISE(ROLLBACK, 'usage_ledger joint"), cte),
    ]
    for schema, sql in mutants:
        try:
            run(schema, sql, rows)
        except ValueError:
            continue
        raise AssertionError("surviving sibling mutant")
    print("[Gate 2] 6 ledger mutants (+3 mismatches per affected route), parent, scrub and rollback mutants killed")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    profiles = [row.split("|") for row in oracle("sql-profiles")]
    assert len(profiles) == 4
    sources = list(literals())
    groups = inventory(SCHEMA, sources, profiles)
    cte, = [q for loc, q in sources if loc.startswith("session.go:") and "WITH RECURSIVE anc(" in q]
    rows = [(s, int(c), int(p), ok == "true") for s, c, p, ok in (r.split("|") for r in oracle("usage-vectors"))]
    expected = [r[3] for r in rows]
    assert len({r[:3] for r in rows}) == 48 and sum(expected) == 15
    check_holds(SCHEMA)
    compiled = compiled_guards(SCHEMA, sources, groups)
    actual = run(SCHEMA, cte, rows)
    for name, table, op, columns, validation in groups:
        if validation in ("usageRowWellFormed", "statement-abort"):
            assert actual[op] == expected, (name, table, op, columns)
        elif validation not in ("clean-and-unindexed", "preserve-empty-id"):
            raise ValueError(validation)
    assert all(v == expected for v in actual.values())
    print(f"[Gate 2] {compiled} compiled writes, {len(groups)} SQL groups, {sum(map(len,groups.values()))} profile applications, 15/48 allowed on each of {ROUTES}")
    if args.self_test:
        self_test(cte, rows, expected)
        # The shared UPDATE trigger can still exist but fail to cover a sibling.
        weakened = SCHEMA.replace("BEFORE UPDATE ON usage_ledger", "BEFORE UPDATE OF latency_ms ON usage_ledger")
        try:
            compiled_guards(weakened, sources, groups)
        except ValueError as err:
            assert "usage_ledger_joint_invariant_guard" in str(err)
        else:
            raise AssertionError("column-restricted UPDATE guard survived")
        samples = {"A": [], "B": []}
        for label in "ABBA" * 3:
            start = time.perf_counter()
            inventory(SCHEMA, sources, profiles)
            if label == "B":
                compiled_guards(SCHEMA, sources, groups)
                run(SCHEMA, cte, rows)
            samples[label].append((time.perf_counter()-start)*1000)
        print("[Gate 4] median ms (A inventory, B including SQLite probes)", {k: round(statistics.median(v), 2) for k,v in samples.items()})


if __name__ == "__main__":
    main()
