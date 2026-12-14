"""SQLite-side checks against a stopped, disposable native service database."""
import re
import sqlite3
from pathlib import Path

from scenario import equal, require

HISTORY = "SELECT coalesce(sum(spent),0),coalesce(sum(held),0) FROM calls"
MODULES = Path(__file__).resolve().parents[1] / "LeanRein"
# Measure the statements in the production path, not copies of the fast query.
READ = re.search(r'def budget .*?let q ← one db "([^"]+)"',
                 (MODULES / "Database.lean").read_text(), re.S)[1]
ACTIVE = re.search(r'let active ← one db "([^"]+)"', (MODULES / "Ledger.lean").read_text())[1]


def row(db, query):
    result, = db.execute(query).fetchall()
    return result


def check(db, expected):
    equal(row(db, HISTORY), expected, "ledger sum")
    equal(row(db, READ), expected, "budget totals")


def old_format(db):
    # The revision 1 runs, calls and events tables are unchanged.
    for name in ("insert", "update", "delete"):
        db.execute("DROP TRIGGER calls_total_" + name)
    db.executescript("DROP TABLE budget_totals; DROP INDEX active_runs; PRAGMA user_version=1;")


def transitions(db):
    db.execute("PRAGMA trusted_schema=OFF")
    check(db, (0, 0))
    db.execute("""INSERT INTO runs(id,request_key,prompt,context,model,max_tokens,max_steps,
               budget_limit,status) VALUES('late','late',x'61',x'7B7D','demo',16,1,150,'cancelled')""")
    db.execute("""INSERT INTO calls(run,step,phase,estimate,held,spent)
               VALUES('late',1,'reconcile_required',100,100,0)""")
    check(db, (0, 100))
    # A final receipt can arrive after cancellation, and can exceed the hold.
    db.execute("SAVEPOINT pending")
    db.execute("UPDATE calls SET phase='settled',held=0,spent=201 WHERE run='late'")
    check(db, (201, 0))
    db.execute("DELETE FROM calls WHERE run='late'")
    check(db, (0, 0))
    db.execute("ROLLBACK TO pending")
    check(db, (0, 100))
    db.execute("DELETE FROM budget_totals")
    try:
        db.execute("UPDATE calls SET phase='refunded',held=0 WHERE run='late'")
    except sqlite3.IntegrityError as exc:
        require("missing budget totals" in str(exc), "wrong trigger failure")
    else:
        raise AssertionError("updated call without a totals row")
    db.rollback()
    check(db, (0, 0))


def steps(db, query, expected):
    count = 0

    def tick():
        nonlocal count
        count += 1
        return 0

    db.set_progress_handler(tick, 1)
    try:
        equal(row(db, query), expected, "measured query")
    finally:
        db.set_progress_handler(None, 0)
    return count


def measure(db):
    db.execute("PRAGMA foreign_keys=ON")
    result = []
    previous = 0
    for n in (100, 1000, 10000):
        rows = [(str(i),) for i in range(previous, n)]
        db.executemany("""INSERT INTO runs(id,request_key,prompt,context,model,max_tokens,max_steps,
                       budget_limit,status) VALUES(?1,?1,x'61',x'7B7D','demo',16,1,150,'completed')""", rows)
        db.executemany("""INSERT INTO calls(run,step,phase,estimate,held,spent)
                       VALUES(?,1,'settled',1,0,1)""", rows)
        check(db, (n, 0))
        # Exclude the first compilation of each query from the comparison.
        equal(row(db, ACTIVE), (0,), "no active runs")
        result.append({"rows": n, "sum": steps(db, HISTORY, (n, 0)),
                       "budget": steps(db, READ, (n, 0)), "active": steps(db, ACTIVE, (0,))})
        previous = n
    db.rollback()
    for field in ("budget", "active"):
        counts = [r[field] for r in result]
        require(min(counts) > 0 and max(counts) <= min(counts) + 2, f"{field} grew with history: {counts}")
    require(result[-1]["sum"] > 90 * result[0]["sum"], "full-scan control did not grow")
    return {"sqlite": sqlite3.sqlite_version, "vm_steps": result}
