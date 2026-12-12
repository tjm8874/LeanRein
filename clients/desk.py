"""Reference CLI for the LeanRein operator API."""
import argparse
import json
import os
from pathlib import Path
import sys
import time
import uuid
from hub import Failure, Hub, ident

EXIT = {"completed": 0, "cancelled": 130, "failed": 1, "waiting_approval": 4,
        "waiting_human_browser": 4, "reconcile_required": 4}


def connect():
    token = Path(os.environ["LEANREIN_TOKEN_FILE"])
    if os.name != "nt" and token.stat().st_mode & 0o077:
        raise Failure(403, "Token file must be private")
    return Hub(os.environ["LEANREIN_URL"], os.environ["LEANREIN_PROJECT"], token.read_text())


def emit(args, kind, **data):
    record = dict(schema_version=1, type=kind, project_id=os.getenv("LEANREIN_PROJECT"), **data)
    if args.json or args.jsonl:
        print(json.dumps(record, ensure_ascii=False), flush=True)
    else:
        print(json.dumps(record, indent=2, ensure_ascii=True), file=sys.stderr if kind == "error" else sys.stdout)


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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices="status usage submit run resume trace takeover return-control cancel".split())
    parser.add_argument("target", nargs="?")
    parser.add_argument("run_id", nargs="?")
    parser.add_argument("--session")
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
        hub = connect()
        if cmd == "submit":
            if sys.stdin.isatty():
                parser.error("Supply the request on standard input")
            key = args.key or uuid.uuid4().hex
            session = args.session or "sess-" + hub.project
            result = hub.submit(session, sys.stdin.read(65537), key, estimate=args.mode != "act")
            emit(args, "accepted" if args.mode == "act" else "result",
                 mode=args.mode, session_id=session, key=key, **result)
        elif cmd == "run":
            if args.target != "show":
                parser.error("Expected run show ID")
            args.target = ident(args.run_id)
            if args.wait:
                return wait(hub, args)
            emit(args, "state", **hub.run(args.target))
        elif cmd in ("takeover", "return-control", "cancel"):
            emit(args, "state", **hub.run(args.target, cmd))
        elif cmd == "resume":
            emit(args, "result", **hub.call("sessions/" + ident(args.target) + "/events"))
        elif cmd == "trace":
            emit(args, "result", trace=hub.call("runs/" + ident(args.target) + "/trace"))
        else:
            emit(args, "result", result=hub.call(cmd))
        return 0
    except Failure as error:
        emit(args, "error", message=str(error), code=error.code)
        return {400: 2, 401: 3, 403: 3, 504: 5}.get(error.code, 1)
    except (OSError, ValueError, KeyError):
        emit(args, "error", message="Check connection, token file and project")
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
