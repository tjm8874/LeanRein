"""Gate 3 reduction for generated, single-statement SQLite fixtures (#245)."""

import sqlite3
import tempfile
from contextlib import ExitStack
from pathlib import Path


def deletions(history):
    """Return removable regions per connection, including nested savepoints."""
    stacks = {}
    regions = []
    for i, (client, sql) in enumerate(history):
        stack = stacks.setdefault(client, [])
        words = sql.upper().split()
        if not words:
            raise ValueError(sql)
        if words[0] == "BEGIN":
            if stack or words[1:] not in ([], ["DEFERRED"], ["IMMEDIATE"]):
                raise ValueError(sql)
            stack.append((i, None))
        elif words[0] == "SAVEPOINT":
            if not stack or len(words) != 2:
                raise ValueError(sql)
            stack.append((i, words[1]))
        elif words[:2] == ["ROLLBACK", "TO"]:
            if len(stack) < 2 or words[2:] != [stack[-1][1]]:
                raise ValueError(sql)
            regions.append({i})
        elif words[0] in {"COMMIT", "ROLLBACK", "RELEASE"}:
            if not stack:
                raise ValueError(sql)
            start, name = stack.pop()
            if name is None and words not in (["COMMIT"], ["ROLLBACK"]):
                raise ValueError(sql)
            if name is not None and words != ["RELEASE", name]:
                raise ValueError(sql)
            regions.append({j for j in range(start, i + 1) if history[j][0] == client})
        elif stack and words[0] in {"UPDATE", "SELECT", "INSERT", "DELETE"}:
            regions.append({i})
        else:
            raise ValueError(sql)
    if any(stacks.values()):
        raise ValueError("open transaction")
    return sorted(regions, key=len, reverse=True)


def reduce_history(history, replay, failure):
    """Greedy 1-minimum under region deletion. Never preserve a SQL error."""
    if not failure or replay(history) != failure:
        raise ValueError("failure did not reproduce")
    while True:
        for region in deletions(history):
            candidate = [row for i, row in enumerate(history) if i not in region]
            if candidate and replay(candidate) == failure:
                history = candidate
                break
        else:
            return history


def replay_reads(history, expected, observed=None):
    """Execute each candidate on a new WAL. Identify the exact failed read."""
    deletions(history)
    with tempfile.TemporaryDirectory() as d, ExitStack() as stack:
        clients = {}
        for name in ("reader", "writer"):
            db = sqlite3.connect(Path(d) / "trace.db", isolation_level=None, timeout=0)
            stack.callback(db.close)
            clients[name] = db
        assert db.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
        db.executescript("CREATE TABLE t(v INTEGER); INSERT INTO t VALUES(0)")
        failure = None
        try:
            for client, sql in history:
                rows = clients[client].execute(sql).fetchall()
                if (client, sql) in expected:
                    want = expected[client, sql]
                    if rows != [(want,)] and failure is None:
                        failure = client, sql, want, rows
                    elif observed is not None and rows:
                        observed[client, sql] = rows[0][0]
        except sqlite3.Error:
            return "sql_error"
    return failure


def check_levels(oracle):
    first = ("reader", "SELECT v FROM t /*snapshot*/")
    again = ("reader", "SELECT v FROM t /*repeat*/")
    before = ("writer", "SELECT v FROM t /*before*/")
    last = ("writer", "SELECT v FROM t /*next*/")
    history = [("reader", "BEGIN DEFERRED"), first, ("writer", "BEGIN IMMEDIATE"), before,
               ("writer", "UPDATE t SET v=v+1"), ("writer", "COMMIT"), again,
               ("reader", "COMMIT"), ("writer", "BEGIN IMMEDIATE"), last, ("writer", "COMMIT")]

    def check(rows, expected, inject=False):
        def replay(candidate):
            return replay_reads(candidate, expected)

        observed = {}
        failed = replay_reads(rows, expected, observed)
        if failed == "sql_error":
            raise AssertionError(f"invalid SQLite fixture: {rows}")
        if not failed:
            if inject:
                raise AssertionError("negative control survived")
            assert observed.keys() == expected.keys()
            return observed
        reduced = reduce_history(rows, replay, failed)
        if not inject:
            raise AssertionError(f"WAL mismatch {failed}, reduced SQL: {reduced}")
        assert len(reduced) <= 6 and replay(reduced) == failed, reduced
        assert [sql.split()[0] for _, sql in reduced] == [
            "BEGIN", "SAVEPOINT", "UPDATE", "SELECT", "RELEASE", "COMMIT"], reduced

    reads = check(history, {first: 0, before: 0, again: 0, last: 1})
    # Deliberately wrong expectation inside a savepoint. The unrelated
    # rolled-back write, other client, and all noise transactions must vanish.
    probe = ("reader", "SELECT v FROM t /*injected*/")
    noise = [("writer", "BEGIN"), ("writer", "SELECT v FROM t"), ("writer", "ROLLBACK")]
    check(noise * 12 + [("reader", "BEGIN IMMEDIATE"), ("reader", "SAVEPOINT s"),
                        ("reader", "UPDATE t SET v=99"), ("reader", "ROLLBACK TO s"),
                        ("reader", "UPDATE t SET v=1"), *noise, probe,
                        ("reader", "RELEASE s"), ("reader", "COMMIT")] + noise * 8, {probe: 0}, True)
    assert replay_reads([("reader", "BEGIN"), ("reader", "SELECT invalid FROM t"),
                         ("reader", "COMMIT")], {}) == "sql_error"
    # Snapshot time, commit, read key/version, optional write key/version.
    # The observed WAL reads above are strictly serializable. Skew is synthetic.
    histories = [
        [[1, 4, 1, reads[again], 0, 0], [2, 3, 1, reads[before], 1, reads[last]],
         [5, 6, 1, reads[last], 0, 0]],
        [[1, 3, 1, 0, 2, 1], [2, 4, 2, 0, 1, 1]],
        [[1, 3, 1, 0, 1, 1], [2, 4, 1, 0, 1, 1]],
        [[1, 2, 1, 0, 1, 1], [3, 4, 1, 0, 0, 0]],
        [[1, 2, 1, 1, 0, 0]], [[1, 2, 1, 0, 1, 2]],
        [[1, 2, 1, 0, 1, 1], [2, 3, 1, 1, 0, 0]],
    ]
    actual = oracle(histories)
    assert actual == ["strict", "snapshot_only"] + ["invalid"] * 5, actual
    print("[Gate 3] WAL repeatable reads, isolation levels and 71 -> 6 SQL reduction OK")
