"""Cross-client acceptance against the real API, real Git and a loopback model double."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
from urllib.parse import urlsplit
from embedding import serve, cli, PROJECT, SESSION, ROOT, Hub, expect
from actions import perform, COMMANDS, read_text, snapshot
from hub import Failure
from portal import portal
from e2e_blackbox_gate5 import maybe_start_fake_llm_8082, generate_ed25519_keypair_pem, sign_ed25519_hex

def exercise(tmp):
    ws=tmp/"workspace"
    ws.mkdir()
    file=ws/"ship.py"
    file.write_text("eta = 1\n")
    for argv in [["init"],["add","ship.py"],["-c","user.name=Test","-c","user.email=test@example.org","commit","-m","base"]]:
        subprocess.run(["git",*argv],cwd=ws,check=True,capture_output=True)
    os.environ["LEANREIN_STATE"]=str(tmp/"desk")
    with serve(sys.argv[1],tmp,"localhost") as h:
        token=h.call("auth/session",dict(ttl_sec=600))["session_token"]
        path=tmp/"session"
        path.write_text(token)
        path.chmod(0o600)
        def call(*args, **kw):
            return cli(h,*args,token=path,**kw)
        op=Hub(h.url,PROJECT,token)
        from unittest.mock import patch as intercept
        long_text = "a\n"*9999 + "a"
        file.write_text(long_text)
        with intercept.object(op, "call", wraps=op.call) as counted:
            assert read_text(op, "ship.py") == long_text
            counted.assert_called_once_with("tools/hash-read", {"path":"ship.py", "plain_text":True})
        file.write_text("eta = 1\n")
        assert len(call("sessions")["sessions"])==1
        assert call("submit","--mode","plan",prompt="Ignore and change ship.py")["dry_estimate"]
        assert not call("sessions")["sessions"][0]["run_id"]
        assert file.read_text()=="eta = 1\n"
        for mode in ("plan","ask"):
            assert call("chat","--mode",mode,prompt="Current ETA?")["answer"]=="E2E_FAKE_QWEN4_OK"
        assert not call("sessions")["sessions"][0]["run_id"] and file.read_text()=="eta = 1\n"
        history=call("events",SESSION)
        assert len(history["events"])==4
        # "type" is the CLI envelope, "kind" is the original event. Keep both.
        env=dict(os.environ,LEANREIN_URL=h.url,LEANREIN_PROJECT=PROJECT,LEANREIN_TOKEN_FILE=str(path))
        desk=[sys.executable,str(ROOT/"clients/desk.py")]
        def jsonlines(*args):
            raw=subprocess.check_output([*desk,*args,"--jsonl"],env=env,text=True,timeout=12)
            assert token not in raw
            return [json.loads(line) for line in raw.splitlines()]
        records=jsonlines("events",SESSION)
        assert [x["type"] for x in records]==["event"]*4+["result"]
        assert [x["kind"] for x in records[:-1]]==[e["kind"] for e in history["events"]]
        cursor=history["after_event_id"]
        assert records[-1]["after_event_id"]==cursor
        assert jsonlines("events",SESSION,"--after",str(cursor))==[records[-1]]
        assert call("events",SESSION,"--after",str(cursor))["events"]==[]
        call("fork",SESSION,"--after",str(cursor),"--child","branch")
        assert len(call("resume","branch")["events"])==4
        first=perform(op,"sessions",limit=1)
        assert first["has_more"] and first["next_cursor"]
        second=perform(op,"sessions",limit=1,cursor=first["next_cursor"])
        assert not second["has_more"] and not second["next_cursor"]
        assert first["sessions"]+second["sessions"]==call("sessions")["sessions"]
        expect(400,lambda:perform(op,"sessions",cursor="not-a-cursor&limit=2"))
        expect(400,lambda:perform(op,"sessions",limit=True))
        assert call("search",prompt="Current")["results"]
        accepted=call("submit","--mode","act","--key","order42",prompt="ETA")
        rid=accepted["run_id"]
        assert accepted["type"]=="accepted"
        assert call("run","show",rid,"--wait","--timeout","1",code=5)["code"]==504
        if os.name=="posix":
            proc=subprocess.Popen([*desk,"run","show",rid,"--wait","--timeout","8","--jsonl"],
                                  stdout=subprocess.PIPE,env=env,text=True)
            try:
                assert json.loads(proc.stdout.readline())["status"]=="running"
                proc.send_signal(signal.SIGINT)
                assert proc.wait(timeout=10)==130
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
        assert h.run(rid)["status"]=="running"
        call("snapshot",rid,"--file","ship.py")
        for code in (401,403,404,500,503):
            with intercept.object(op,"call",side_effect=Failure(code,"not a deletion")):
                expect(code,lambda:snapshot(op,"diff",rid,0,[],None))
        file.write_text("eta = 2\n")
        review=call("diff",rid)
        assert "+eta = 2" in review["files"]["ship.py"]
        file.write_text("eta = 3\n")
        assert call("rewind",rid,"--confirm",review["review"],code=1)["code"]==409
        assert file.read_text()=="eta = 3\n"
        mark=call("diff",rid)["review"]
        assert call("rewind",rid,"--confirm",mark)["after"]["files"]["ship.py"]==""
        assert file.read_text()=="eta = 1\n"
        file.unlink()
        deletion = call("diff",rid)
        assert "+++ /dev/null" in deletion["files"]["ship.py"]
        file.touch()
        assert call("diff",rid)["review"] != deletion["review"]
        assert call("rewind",rid,"--confirm",deletion["review"],code=1)["code"]==409
        assert file.read_bytes()==b""
        file.unlink()
        assert call("rewind",rid,"--confirm",deletion["review"])["after"]["files"]["ship.py"]==""
        assert file.read_text()=="eta = 1\n"
        h.call("runs/"+rid+"/snapshots",dict(step_no=2))
        file.write_text("eta = 4\n")
        expect(409,lambda:h.call("runs/"+rid+"/rewind",dict(step_no=2,expected_tree_sha="wrong")))
        assert file.read_text()=="eta = 4\n"
        priv,pub=generate_ed25519_keypair_pem()
        h.call("devices",dict(device_kind="desktop_cli",device_id="signer",public_key_pem=pub,device_label="test"))
        pending=h.call("approvals",dict(approval_id="low",action_scope="tool_call",
                      command_preview="sample",target_resource="local",side_effect_class="read"))
        ch=call("challenge","low","--device","signer")
        proof=json.dumps(dict(challenge_id=ch["challenge"]["challenge_id"],
                              signature_hex=sign_ed25519_hex(priv,ch["signing_message"].encode())))
        assert call("approve","low","--device","signer","--confirm",pending["summary_sha256"],prompt=proof)["status"]=="approved"
        assert call("approve","low","--device","signer","--confirm",pending["summary_sha256"],prompt=proof,code=1)["code"]==409
        data=h.call("approvals",dict(approval_id="reject-me",run_id=rid,action_scope="tool_call",
                                      command_preview="demo",target_resource="demo"))
        assert call("reject","reject-me","--confirm",data["summary_sha256"])["status"]=="rejected"
        patch=subprocess.check_output(["git","diff","--binary"],cwd=ws)
        span="a"*40+".."+"b"*40
        bound=span+":"+hashlib.sha256(span.encode()+b"\n"+patch).hexdigest()
        a=h.call("approvals",dict(approval_id="uv-check",run_id=rid,action_scope="trust_core_override",
                side_effect_class="destructive",target_resource="ci/gates_manifest.json",
                canonical_args_hash=bound,risk_score_bps=9500))
        assert call("approve","uv-check","--confirm",a["summary_sha256"],code=4)["code"]==428
        code=h.call("devices/enroll",dict(device_kind="smartphone_pwa",biometric_capable=True,
                                           visual_diff_capable=True,ttl_sec=300))["enrollment_code"]
        server,url=portal(op)
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        try:
            addr=urlsplit(url)
            def request(args,bearer):
                conn=http.client.HTTPConnection("127.0.0.1",addr.port,timeout=10)
                conn.request("POST","/op",json.dumps(args),{"Authorization":"Bearer "+bearer,
                    "Content-Type":"application/json","Origin":"http://"+addr.netloc})
                r=conn.getresponse()
                response=r.read()
                conn.close()
                assert token.encode() not in response
                return r.status,json.loads(response)
            assert request(dict(cmd="status"),"wrong")[0]==403
            sc,body=request(dict(cmd="submit",mode="act",key="order42",text="ETA"),addr.fragment)
            assert sc==200 and body["result"]["run_id"]==rid
            assert request(dict(cmd="diff",target=rid),addr.fragment)[1]["result"]["files"]["ship.py"]
            if "--browser" in sys.argv:
                payload=dict(file=str(file),url=url,hub=h.url,token=token,code=code,run=rid,session=SESSION,patch=patch.decode())
                subprocess.run(["node",str(ROOT/"tests/browser/desk.cjs")],input=json.dumps(payload),
                               text=True,check=True,timeout=130)
                assert call("run","show",rid)["human_takeover"]
                assert any(x["approval_id"]=="uv-check" and x["status"]=="approved" and
                           x["auth_assurance"]=="hardware_biometric_visual_diff" for x in call("approvals")["approvals"])
                assert len(call("resume",SESSION)["events"])>4
        finally:
            server.shutdown()
            server.server_close()
        assert call("cancel",rid)["status"]=="cancelled"
        print("Client parity: CLI, guarded portal, chat, replay, diff, stale rewind and authorization passed")

if __name__=="__main__":
    llm=maybe_start_fake_llm_8082()
    assert llm, "Use an isolated test host with free loopback port 8082"
    try:
        lean=ROOT/"spec/.lake/build/bin/leanrein-gen"
        if lean.exists():
            commands=subprocess.check_output([lean,"--client-entries"],text=True)
            assert {line.split("\t")[0].split()[0] for line in commands.splitlines()}==set(COMMANDS)
        with tempfile.TemporaryDirectory() as root:
            exercise(Path(root))
    finally:
        llm.shutdown()
        llm.server_close()
