"""Reference CLI for the LeanRein operator API."""
import argparse
import json
import os
from pathlib import Path
import sys
import time
from hub import Failure, Hub, ident
from actions import COMMANDS, perform

EXIT = {"completed": 0, "cancelled": 130, "failed": 1, "waiting_approval": 4,
        "waiting_human_browser": 4, "reconcile_required": 4}


def connect(timeout=10):
    token = Path(os.environ["LEANREIN_TOKEN_FILE"])
    if os.name != "nt" and token.stat().st_mode & 0o077:
        raise Failure(403, "Token file must be private")
    return Hub(os.environ["LEANREIN_URL"], os.environ["LEANREIN_PROJECT"], token.read_text(), timeout=timeout)


def emit(args, category, **data):
    record = {**data,"schema_version":1,"type":category,"project_id":os.getenv("LEANREIN_PROJECT")}
    if args.json or args.jsonl:
        print(json.dumps(record, ensure_ascii=False), flush=True)
    else:
        readable = json.dumps(record,indent=2,ensure_ascii=False)
        safe = "".join(c if c.isprintable() or c=="\n" else ascii(c)[1:-1] for c in readable)
        print(safe, file=sys.stderr if category=="error" else sys.stdout)


def wait(hub, args):
    deadline = time.monotonic() + args.timeout
    while time.monotonic() < deadline:
        try:
            state = hub.call("runs/" + ident(args.target), timeout=max(.01, deadline-time.monotonic()))
            status = state["status"]
            if state.get("run_id") != args.target or status not in {*EXIT, "running", "queued"}:
                raise Failure(502, "Unknown run state")
            if args.jsonl or status in EXIT:
                emit(args, "approval_required" if status == "waiting_approval" else "state", **state)
            if status in EXIT:
                return EXIT[status]
        except Failure as error:
            if error.code != 503:
                raise
        time.sleep(min(.5, max(0, deadline-time.monotonic())))
    raise Failure(504, "Wait expired. Run was not cancelled.")


def shell(hub,args):
    if not sys.stdin.isatty() or args.json or args.jsonl:
        raise Failure(400,"shell requires an interactive terminal")
    session = ident(args.session or "sess-"+hub.project)
    commands = ["/plan ","/resume ","/diff ","/sessions","/quit"]
    try:
        import readline
        readline.set_completer(lambda prefix,n: ([v for v in commands if v.startswith(prefix)]+[None])[n])
        readline.parse_and_bind("tab: complete")
    except ImportError:
        pass
    print(" · ".join(commands))
    while True:
        try:
            line = input(f"{hub.url} {hub.project}/{session} ask> ").strip()
            cmd,_,value = line.partition(" ")
            if cmd=="/quit":
                return 0
            if cmd=="/resume":
                result = perform(hub,"resume",value)
                session = ident(value)
            elif cmd=="/sessions":
                result = perform(hub,"sessions")
            elif cmd=="/diff":
                result = perform(hub,"diff",value)
            elif cmd.startswith("/") and cmd!="/plan":
                print(" · ".join(commands))
                continue
            else:
                result = perform(hub,"chat",session=session,mode="plan" if cmd=="/plan" else "ask",
                                 text=value if cmd=="/plan" else line)
            emit(args,"result",**result)
        except Failure as error:
            print(str(error),file=sys.stderr)
        except EOFError:
            return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=COMMANDS+["shell","gui","completion"])
    parser.add_argument("target", nargs="?")
    parser.add_argument("run_id", nargs="?")
    parser.add_argument("--session")
    parser.add_argument("--file", dest="paths", action="append")
    parser.add_argument("--step", type=int, default=0)
    parser.add_argument("--after",type=int, default=0)
    parser.add_argument("--child")
    parser.add_argument("--device")
    parser.add_argument("--confirm")
    parser.add_argument("--key")
    parser.add_argument("--mode", choices=["ask", "plan", "act"], default="ask")
    parser.add_argument("--wait", action="store_true")
    parser.add_argument("--timeout", type=int, default=60)
    fmt = parser.add_mutually_exclusive_group()
    fmt.add_argument("--json", action="store_true")
    fmt.add_argument("--jsonl", action="store_true")
    args = parser.parse_args()
    try:
        cmd = args.command
        if args.wait and cmd != "run" or args.timeout <= 0 or args.run_id and cmd != "run":
            parser.error("Invalid arguments")
        if cmd == "completion":
            print(" ".join(COMMANDS))
            return 0
        start = time.monotonic()
        hub = connect(min(10,args.timeout) if args.wait else 10)
        if args.wait:
            args.timeout -= time.monotonic()-start
        if cmd=="gui":
            from portal import serve
            serve(hub)
            return 0
        if cmd=="shell":
            return shell(hub,args)
        if cmd=="run":
            if args.target!="show":
                parser.error("Expected run show ID")
            args.target = ident(args.run_id)
            if args.wait:
                return wait(hub,args)
        text = ""
        if cmd in ("submit","chat","search","approve"):
            if sys.stdin.isatty():
                parser.error("Supply text or signed proof on standard input")
            text = sys.stdin.read(65537)
        if cmd=="submit" and args.mode=="act" and not args.key:
            parser.error("Use --key for safe replay")
        data = perform(hub,cmd,args.target,session=args.session,mode=args.mode,key=args.key,
                       step=args.step,paths=args.paths,after=args.after,child=args.child,
                       text=text,confirm=args.confirm,device=args.device)
        kind = "accepted" if cmd=="submit" and args.mode=="act" else "state" if cmd=="run" else "result"
        if cmd=="events" and args.jsonl:
            for event in data["events"]:
                emit(args,"event",**event)
            data.pop("events")
        emit(args,kind,**data)
        return 0
    except Failure as error:
        if args.wait and error.code==503:
            error = Failure(504,"Hub unavailable while waiting")
        emit(args, "error", message=str(error), code=error.code)
        return {400: 2, 401: 3, 403: 3, 428: 4, 504: 5}.get(error.code, 1)
    except (OSError, ValueError, KeyError):
        emit(args, "error", message="Check connection, token file and project")
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
