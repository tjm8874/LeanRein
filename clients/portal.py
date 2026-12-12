"""Private, loopback-only operator UI. One short-lived Hub session per process."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import threading
from actions import perform
from hub import Failure

STATIC = {"/":("index.html","text/html"), "/desk.js":("desk.js","text/javascript"),
          "/desk.css":("desk.css","text/css")}


def portal(hub):
    if not hub.token.startswith("lrs_"):
        raise Failure(403,"The operator UI requires a short-lived session token")
    key = secrets.token_urlsafe(32)
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        timeout = 15

        def log_message(self, *_):
            pass

        def reply(self, status, body, mime="application/json"):
            self.send_response(status)
            self.send_header("Cache-Control","no-store")
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("Referrer-Policy","no-referrer")
            self.send_header("Content-Security-Policy","default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
            self.send_header("Content-Type",mime+"; charset=utf-8")
            self.send_header("Content-Length",str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.headers.get("Host") != host or self.path not in STATIC:
                return self.reply(404,b"{}")
            name,mime = STATIC[self.path]
            self.reply(200,Path(__file__).with_name(name).read_bytes(),mime)

        def do_POST(self):
            if (self.path!="/op" or self.headers.get("Host")!=host or self.headers.get("Origin")!="http://"+host
                    or self.headers.get("Content-Type")!="application/json"
                    or not secrets.compare_digest(self.headers.get("Authorization","").encode(),("Bearer "+key).encode())):
                return self.reply(403,b'{"error":"Reconnect from the terminal"}')
            try:
                size = int(self.headers.get("Content-Length","0"))
                if not 0<size<=131072:
                    raise Failure(413,"Invalid request size")
                args = json.loads(self.rfile.read(size))
                cmd = args.pop("cmd")
                if cmd in ("challenge","approve"):
                    raise Failure(403,"Use the Hub signing console")
                if cmd=="submit" and not args.get("key"):
                    raise Failure(400,"Supply a replay key")
                with lock:
                    result = perform(hub,cmd,**args)
                body = dict(result=result,project=hub.project,hub=hub.url)
                self.reply(200,json.dumps(body).encode())
            except Failure as error:
                self.reply(error.code,json.dumps(dict(error=str(error))).encode())
            except (KeyError, ValueError, TypeError, AttributeError, OSError):
                self.reply(400,b'{"error":"Invalid request or unavailable state"}')

    server = ThreadingHTTPServer(("127.0.0.1",0),Handler)
    host = f"127.0.0.1:{server.server_port}"
    return server, "http://"+host+"/#"+key


def serve(hub):
    import webbrowser
    server, url = portal(hub)
    with server:
        print("Private operator link (do not share):",url,flush=True)
        webbrowser.open(url)
        server.serve_forever()
