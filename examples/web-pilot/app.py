"""Loopback-only shipment memo pilot. All fixtures expire with this process."""
import hashlib
import hmac
import json
import secrets
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
TABLE = (HERE / "rules.txt").read_bytes()
if hashlib.sha256(TABLE).hexdigest() != (HERE / "rules.sha256").read_text().strip():
    raise ValueError("regenerate the Lean decision table")
RULES = [[{"true": True, "false": False}[s] for s in row.split()]
         for row in TABLE.decode().splitlines()]


def decide(column, *bits):
    return RULES[sum(int(bool(x)) << i for i, x in enumerate(bits))][column]


class Pilot(HTTPServer):
    def __init__(self, port=0):
        super().__init__(("127.0.0.1", port), Handler)
        self.key = secrets.token_hex(32).encode()
        self.tokens = {u: secrets.token_hex(32) for u in ("alice", "bob", "viewer", "disabled")}
        # HTTPServer serializes requests. The test driver starts it on a second thread.
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.db.executescript("""
          CREATE TABLE users(name TEXT PRIMARY KEY,active INT,editor INT,paid INT,seq INT);
          INSERT INTO users VALUES ('alice',1,1,0,0),('bob',1,1,1,0),
                                   ('viewer',1,0,1,0),('disabled',0,1,1,0);
          CREATE TABLE memo(id TEXT PRIMARY KEY,owner TEXT,body TEXT);
          INSERT INTO memo VALUES ('demo','viewer','read only');
        """)

    def server_close(self):
        self.db.close()
        super().server_close()


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, value=None):
        data = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def request_api(self):
        try:
            n = int(self.headers.get("Content-Length", "0"))
            if not 0 <= n <= 4096:
                return self.reply(413)
            raw = self.rfile.read(n)
            data = json.loads(raw or b"{}")
            if not isinstance(data, dict):
                return self.reply(400)
        except (ValueError, RecursionError):
            return self.reply(400)
        db = self.server.db
        user = self.headers.get("X-User", "")
        row = db.execute("SELECT active,editor,paid,seq FROM users WHERE name=?", (user,)).fetchone()
        if not row:
            return self.reply(403)
        active, editor, paid, seq = row
        if self.path == "/billing" and self.command == "POST":
            mac = hmac.digest(self.server.key, raw, "sha256").hex().encode()
            signed = hmac.compare_digest(mac, self.headers.get("X-Signature", "").encode())
            current = data.get("seq")
            if not signed or data.get("user") != user:
                return self.reply(403)
            if type(current) is not int or not 0 < current < 2**63 or type(data.get("purchase")) is not bool:
                return self.reply(400)
            new = decide(1, paid, signed, current > seq, data["purchase"])
            with db:
                db.execute("UPDATE users SET paid=?,seq=max(seq,?) WHERE name=?", (new, current, user))
            return self.reply(200, new)
        valid = hmac.compare_digest(self.headers.get("Authorization", "").encode(),
                                    ("Bearer " + self.server.tokens[user]).encode())
        login = decide(0, valid, active)
        if not login:
            return self.reply(403)
        if self.path == "/login" and self.command == "POST":
            return self.reply(200, {"editor": bool(editor), "paid": bool(paid)})
        parts = self.path.split("/")
        if len(parts) != 3 or parts[1] != "memo" or not parts[2].isalnum():
            return self.reply(404)
        key = parts[2]
        memo = db.execute("SELECT owner,body FROM memo WHERE id=?", (key,)).fetchone()
        create = self.command == "POST"
        owner = memo[0] == user if memo else create
        if not decide(2, login, owner, editor, paid, self.command != "GET"):
            return self.reply(403)
        with db:
            if self.command == "GET":
                return self.reply(200, memo[1])
            if self.command == "DELETE":
                db.execute("DELETE FROM memo WHERE id=? AND owner=?", (key, user))
            elif not isinstance(data.get("body"), str):
                return self.reply(400)
            elif create:
                if memo:
                    return self.reply(409)
                db.execute("INSERT INTO memo VALUES (?,?,?)", (key, user, data["body"]))
            else:
                db.execute("UPDATE memo SET body=? WHERE id=? AND owner=?", (data["body"], key, user))
        return self.reply(200)

    do_GET = do_POST = do_PUT = do_DELETE = request_api


if __name__ == "__main__":
    with Pilot() as server:
        print("Local demo only", server.server_address, server.tokens, server.key.decode(), flush=True)
        server.serve_forever()
