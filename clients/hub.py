"""Loopback API v1 adapter for a single project. Python 3.11+, no proxy or redirects."""
import hashlib
import http.client
import json
import re
from urllib.parse import urlsplit


class Failure(Exception):
    def __init__(self, code, reason):
        self.code = code
        super().__init__(reason)


class FileMissing(Failure):
    pass


def ident(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.:-]{0,126}", value):
        raise Failure(400, "Invalid identifier")
    return value


class Hub:
    def __init__(self, url, project, token, timeout=10):
        addr = urlsplit(url)
        if (addr.scheme != "http" or addr.hostname not in ("localhost","127.0.0.1") or not addr.port
                or url != f"http://{addr.hostname}:{addr.port}"):
            raise Failure(400, "Expected http://127.0.0.1:PORT")
        self.url, self.port, self.project = url, addr.port, ident(project)
        self.token, self.timeout = token.strip(), timeout
        info = self.call("status")
        if info.get("project_id") != project or info.get("product") != "LeanRein":
            raise Failure(403, "Project mismatch")

    def call(self, path, data=None, *, key=None, timeout=None, stream=False):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout or self.timeout)
        headers = {"Host":urlsplit(self.url).netloc,"Authorization": "Bearer " + self.token, "Origin": self.url,
                   "Content-Type": "application/json"}
        if key:
            headers["Idempotency-Key"] = ident(key)
        try:
            conn.request("GET" if data is None else "POST", "/api/v1/" + path,
                         None if data is None else json.dumps(data, ensure_ascii=False).encode(), headers)
            response = conn.getresponse()
            if path == "tools/hash-read" and response.status == 404:
                body = json.loads(response.read(4096))
                if isinstance(body, dict) and body.get("code") == "file_missing":
                    raise FileMissing(404, "Workspace file missing")
            if not 200 <= response.status < 300:
                raise Failure(response.status, f"Hub HTTP {response.status}")
            raw = response.read(16*1024*1024+1)
            if len(raw) > 16*1024*1024:
                raise Failure(502, "Response too large")
            if stream:
                return raw.decode()
            result = json.loads(raw)
            if not isinstance(result, dict):
                raise Failure(502, "Invalid response")
            return result
        except (OSError, http.client.HTTPException, ValueError) as error:
            raise Failure(503, "Connection interrupted or invalid response. Reconcile before retry.") from error
        finally:
            conn.close()

    def submit(self, session, prompt, key, *, estimate=False):
        if not isinstance(prompt, str) or not prompt.strip() or len(prompt.encode()) > 65536:
            raise Failure(400, "Expected a request of 1–65536 bytes")
        path = f"sessions/{ident(session)}/runs"
        if estimate:
            return self.call(path + "?dry_estimate=true", {"prompt": prompt})
        result = self.call(path, {"prompt": prompt, "idempotency_key": ident(key)}, key=key)
        ident(result.get("run_id"))
        return result

    def run(self, run_id, action=None):
        path = "runs/" + ident(run_id)
        if action in ("takeover", "return-control", "cancel"):
            self.call(path + "/" + action, {})
        elif action is not None:
            raise Failure(400, "Unknown action")
        result = self.call(path)
        if result.get("run_id") != run_id:
            raise Failure(502, "Wrong run")
        return result


def application(hub, authenticate):
    """Mount behind trusted authentication. authenticate(environ) returns a stable user ID or None."""
    def app(env, start):
        try:
            user = authenticate(env)
            if not user:
                raise Failure(401, "Login required")
            if env["REQUEST_METHOD"] != "POST" or env.get("CONTENT_TYPE") != "application/json":
                raise Failure(400, "Expected a JSON POST")
            if env.get("HTTP_ORIGIN") and env["HTTP_ORIGIN"] != env.get("leanrein.trusted_origin"):
                raise Failure(403, "Origin denied")
            length = int(env.get("CONTENT_LENGTH") or 0)
            if not 0 < length <= 131072:
                raise Failure(413, "Invalid length")
            req = json.loads(env["wsgi.input"].read(length))
            if not isinstance(req, dict) or set(req) != {"ticket", "prompt"}:
                raise Failure(400, "Expected ticket and prompt")
            # Identity comes from the host, never the browser. Persist the ticket before calling.
            key = hashlib.sha256(json.dumps([hub.project, ident(user), ident(req["ticket"])]).encode()).hexdigest()
            accepted = hub.submit("sess-" + hub.project, req["prompt"], key)
            state = hub.run(accepted["run_id"])
            result = {k: state[k] for k in ("run_id", "status", "human_takeover")}
            status = "202 Accepted"
        except Failure as error:
            status, result = f"{error.code} Request failed", {"error": str(error)}
        except (ValueError, KeyError, TypeError):
            status, result = "400 Bad Request", {"error": "Bad request"}
        start(status, [("Content-Type", "application/json"), ("Cache-Control", "no-store")])
        return [json.dumps(result).encode()]
    return app
