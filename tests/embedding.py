"""Release test against two real servers. The business app never opens the Hub DB."""
import concurrent.futures
import contextlib
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from wsgiref.simple_server import make_server

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "clients"))
from hub import Hub, Failure, application

PROJECT = "shipping"
SESSION = "sess-" + PROJECT


@contextlib.contextmanager
def serve(binary, tmp, host="127.0.0.1"):
    ws = tmp / "workspace"
    ws.mkdir(exist_ok=True)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        addr = f"{host}:{sock.getsockname()[1]}"
    path = tmp / "state/leanrein" / PROJECT / "api.token"
    proc = subprocess.Popen([str(Path(binary).resolve()), "serve", "--project", PROJECT, "--addr", addr],
                            cwd=ws, env={"PATH": os.environ["PATH"], "HOME": str(tmp),
                            "XDG_STATE_HOME": str(tmp / "state")}, stdout=subprocess.DEVNULL)
    try:
        for _ in range(150):
            if proc.poll() is not None:
                raise RuntimeError("Hub exited")
            try:
                hub = Hub("http://" + addr, PROJECT, path.read_text())
                break
            except (Failure, FileNotFoundError):
                time.sleep(.08)
        else:
            raise RuntimeError("Hub did not start")
        hub.proc = proc
        hub.path = path
        yield hub
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.wait(timeout=8)


def cli(hub, *args, prompt="", code=0, token=None):
    env = dict(os.environ, LEANREIN_URL=hub.url, LEANREIN_PROJECT=PROJECT,
               LEANREIN_TOKEN_FILE=str(token or hub.path))
    p = subprocess.run([sys.executable, str(ROOT / "clients/desk.py"), *args, "--json"],
                       input=prompt, text=True, capture_output=True, env=env, timeout=15)
    assert p.returncode == code, (args, p.returncode, p.stderr, p.stdout)
    assert hub.token not in p.stdout + p.stderr
    return json.loads(p.stdout)


def expect(code, action):
    try:
        action()
    except Failure as e:
        assert e.code == code, (code, e.code)
        return
    raise AssertionError(f"Expected failure {code}")


def business(hub, ticket="shipment-84", user="alice", prompt="出荷一覧に搬入予定日を追加", want=202):
    app = application(hub, lambda env: "employee" if env.get("HTTP_AUTHORIZATION") == "Bearer alice" else None)
    with make_server("127.0.0.1", 0, app) as server:
        thread = threading.Thread(target=server.handle_request, daemon=True)
        thread.start()
        c = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=15)
        c.request("POST", "/", json.dumps(dict(ticket=ticket, prompt=prompt)),
                  {"Content-Type": "application/json", "Authorization": "Bearer " + user})
        r = c.getresponse()
        data = r.read()
        c.close()
        thread.join(timeout=2)
        assert r.status == want and hub.token.encode() not in data, (r.status, data)
        return json.loads(data)


def test(old, new, tmp):
    ws = tmp / "workspace"
    ws.mkdir()
    file = ws / "ship.py"
    file.write_text("shipment = 1\n")
    for args in [["init"], ["add","ship.py"], ["-c","user.email=app@example.org","-c","user.name=App","commit","-m","Initial"]]:
        subprocess.run(["git",*args],cwd=ws,check=True,capture_output=True)
    with serve(old, tmp) as h:
        before = business(h)["run_id"]
        h.call(f"sessions/{SESSION}/events", dict(kind="user_msg", text="ETA", run_id=before))
    shutil.copytree(tmp / "state", tmp / "backup")
    with serve(new, tmp) as h:
        assert business(h)["run_id"] == before
        business(h, user="other", want=401)
        business(h, prompt="changed", want=422)
        expect(403, lambda: Hub(h.url, "another", h.token))
        expect(401, lambda: Hub(h.url, PROJECT, "wrong"))
        assert cli(h, "resume", SESSION)["events"][0]["text_content"] == "ETA"
        path = "sessions/" + SESSION + "/runs"
        body = dict(prompt="ETA", idempotency_key="same")
        assert h.call(path+"?dry_estimate=true", body, key="same")["dry_estimate"]
        rid = h.call(path, body, key="same")["run_id"]
        assert not h.call(path+"?dry_estimate=true", body, key="same").get("run_id")
        assert cli(h, "submit", "--mode", "plan", prompt="do not write")["dry_estimate"]
        assert cli(h, "submit", "--mode", "act", "--key", "same", prompt="ETA")["run_id"] == rid
        assert cli(h, "run", "show", rid)["status"] == "running"
        assert cli(h, "takeover", rid)["human_takeover"]
        assert not cli(h, "return-control", rid)["human_takeover"]
        prefix = "runs/"+rid+"/"
        assert h.call(prefix+"trace") is not None
        snap = h.call(prefix+"snapshots", {"step_no":0})
        file.write_text("shipment = 2\n")
        # An independent receiver commits a receipt, then the sender loses its reply.
        receipt = tmp/"receiver.log"
        h.call("peer-connectors",dict(connector_id="carrier",peer_principal_id="agent:carrier",
               vendor="openrouter",transport="vendor_api",auth_kind="api_key",credential_ref="keychain:none",
               model_family="grok",trust_zone="external_cloud"))
        h.call("outbox/peer-dispatch",dict(effect_id="shipment-84", connector_id="carrier",
               target_peer="agent:carrier",unleased=True))
        def send(worker):
            h.call("outbox/shipment-84/claim",dict(worker_id=worker))
            with receipt.open("a") as f:
                f.write("shipment-84\n")
        send("original")
        h.proc.kill()
        h.proc.wait()
    with serve(new, tmp) as h:
        assert business(h)["run_id"] == before
        assert cli(h, "submit", "--mode", "act", "--key", "same", prompt="ETA")["run_id"] == rid
        assert h.call("outbox/shipment-84")["lease_owner"]=="original"
        expect(409, lambda: send("restart"))
        assert h.call(prefix+"rewind", {"step_no":0})["restored_tree_sha"] == snap["tree_sha"]
        assert file.read_text() == "shipment = 1\n" and receipt.read_text()=="shipment-84\n"
        def race(_):
            try:
                return h.submit(SESSION, "race", "race")["run_id"]
            except Failure as e:
                assert e.code == 409
                return None
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            ids = [v for v in pool.map(race, range(4)) if v]
        assert set(ids) == {h.submit(SESSION, "race", "race")["run_id"]}
        assert cli(h, "cancel", rid)["status"] == "cancelled"
        assert cli(h, "run", "show", rid, "--wait", code=130)["status"] == "cancelled"
        token = h.call("auth/session", {"ttl_sec":120})["session_token"]
        if "--browser" in sys.argv:
            subprocess.run(["node", str(ROOT/"tests/browser/preview.cjs")], check=True, timeout=90,
                           input=json.dumps(dict(url=h.url, token=token, project=PROJECT,
                                             version=h.call("status")["version"])), text=True)
    (tmp/"state").rename(tmp/"after")
    shutil.copytree(tmp/"backup", tmp/"state")
    with serve(old, tmp) as h:
        assert business(h)["run_id"] == before and h.run(before)["status"] == "running"
        expect(404, lambda: h.run(rid))
    print("Embedding: web app, upgrade, CLI, crash/replay, race, restore and old binary rollback passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as name:
        test(sys.argv[1], sys.argv[2], Path(name))
