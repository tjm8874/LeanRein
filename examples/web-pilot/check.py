"""Check the compiled Lean table, independent SQLite predicates and loopback HTTP."""
import hmac
import json
import subprocess
import threading
from http.client import HTTPConnection
from app import HERE, Pilot, TABLE, decide

oracle = HERE.parents[1] / "spec/.lake/build/bin/leanrein-oracle"
if subprocess.check_output([oracle, "web-table"]) != TABLE:
    raise ValueError("web pilot rule drift")


def request(method, path, code, user="alice", payload=None, auth=True):
    raw = json.dumps(payload).encode() if payload else b""
    headers = {"X-User": user}
    if auth:
        headers["Authorization"] = "Bearer " + app.tokens[user]
        headers["X-Signature"] = hmac.digest(app.key, raw, "sha256").hex()
    conn = HTTPConnection(*app.server_address, timeout=5)
    try:
        conn.request(method, path, raw, headers)
        r = conn.getresponse()
        if r.status != code:
            raise AssertionError((method, path, user, code, r.status))
        return json.loads(r.read())
    finally:
        conn.close()


def scenario():
    if not __debug__:
        raise RuntimeError("acceptance requires assertions")
    for i in range(32):
        bits = [(i >> j) & 1 for j in range(5)]
        expected = app.db.execute("""
          SELECT ?1 AND ?2, CASE WHEN ?2 AND ?3 THEN ?4 ELSE ?1 END,
                 ?1 AND ?2 AND (NOT ?5 OR (?3 AND ?4))
        """, bits).fetchone()
        assert tuple(decide(j, *bits) for j in range(3)) == expected
    request("POST", "/login", 403, auth=False)
    request("POST", "/login", 403, "disabled")
    assert request("POST", "/login", 200) == {"editor": True, "paid": False}
    request("GET", "/memo/demo", 200, "viewer")
    request("DELETE", "/memo/demo", 403, "viewer")
    item = {"body": "dispatch"}
    request("POST", "/memo/A", 403, payload=item)
    event = {"user": "alice", "seq": 1, "purchase": True}
    request("POST", "/billing", 403, payload=event, auth=False)
    request("POST", "/billing", 403, "bob", event)
    assert request("POST", "/billing", 200, payload=event)
    request("POST", "/memo/A", 200, payload=item)
    request("POST", "/memo/A", 409, payload=item)
    for verb in ("POST", "GET", "PUT", "DELETE"):
        request(verb, "/memo/A", 403, "bob", item)
    request("PUT", "/memo/A", 200, payload={"body": "arrived"})
    assert not request("POST", "/billing", 200, payload=dict(event, seq=2, purchase=False))
    assert not request("POST", "/billing", 200, payload=event)
    request("DELETE", "/memo/A", 403)
    assert request("GET", "/memo/A", 200) == "arrived"
    assert request("POST", "/billing", 200, payload=dict(event, seq=3))
    request("DELETE", "/memo/A", 200)
    request("GET", "/memo/A", 403)


with Pilot() as app:
    thread = threading.Thread(target=app.serve_forever, args=(0.02,))
    thread.start()
    try:
        scenario()
    finally:
        app.shutdown()
        thread.join()

ledger = json.loads((HERE / "interventions.json").read_text())
assert ledger["components"] == ["login", "billing", "memo"]
assert ledger["categories"] == ["direction", "specification", "exception", "platform_approval"]
for event in ledger["events"]:
    assert event["component"] in ledger["components"] and event["category"] in ledger["categories"]
for name in ledger["components"]:
    count = sum(e["component"] == name for e in ledger["events"])
    print(name, "human interventions", count, "unassisted", int(count == 0), "/ 1")
