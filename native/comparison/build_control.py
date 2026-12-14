"""Build the unmodified v1 packages and a disposable loopback test host offline."""
import hashlib
import os
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
REVISION = "567d108f6818301a1cb3d824bc58764d82e311f9"
RELEASE = "acab75b1d9db4ea5f10b745deadda014dd4f9eae"  # v1.19.0
RELEASE_DIGEST = "70c7fad5688812a2e682decb56e9c425d79f9a5f25e23f0f183bc0c432ae0001"
SOURCE_DIGEST = "0c1df35914a831890584dceae926aa61689bb16f95690774dcf9fd5c463b574c"


def git(*args):
    # Never try to fetch a missing object from a partial or shallow checkout.
    env = dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="",
               GIT_NO_REPLACE_OBJECTS="1", GIT_TERMINAL_PROMPT="0")
    return subprocess.check_output(["git", *args], cwd=ROOT, env=env)


def copy_control_source(dest, revision=None):
    # Pin all production packages under internal/ plus the root package and its
    # embeds. This works with a shallow clone or a plain source archive.
    files = [
        "go.mod", "go.sum", "assets.go", "db/schema.sql", "ci/trust_core.paths",
        "config/default.leanrein.json", "config/oracle_vectors.leanrein.json",
        "web/index.html", "web/styles.css", "web/app.js", "web/manifest.json",
    ]
    if revision:
        internal = git("ls-tree", "-r", "--name-only", revision, "internal").decode().splitlines()
    else:
        internal = [p.relative_to(ROOT).as_posix() for p in (ROOT / "internal").rglob("*.go")]
    files += [name for name in internal if name.endswith(".go") and not name.endswith("_test.go")]
    digest = hashlib.sha256()
    for rel in sorted(files):
        if revision:
            data = git("cat-file", "blob", revision + ":" + rel)
        else:
            data = (ROOT / rel).read_bytes()
            # v2 adds only this final line to the v1 embedded Gate 0 manifest.
            # Reconstruct the old bytes in the temporary copy. All files must
            # still match the complete digest before any code can be built.
            if rel == "ci/trust_core.paths":
                data = data.removesuffix(b"native/**\n")
        digest.update(rel.encode() + b"\0" + hashlib.sha256(data).digest())
        out = dest / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)
    return digest.hexdigest()


def build_control(dest, revision=None):
    pin = revision or REVISION
    expected = {REVISION: SOURCE_DIGEST, RELEASE: RELEASE_DIGEST}[pin]
    digest = copy_control_source(dest, revision)
    if digest != expected:
        raise RuntimeError(f"v1 source differs from {pin}: sha256={digest}")
    host = dest / "control" / "main.go"
    host.parent.mkdir()
    host.write_bytes((HERE / "go_control.go.txt").read_bytes())
    binary = dest / "go-control"
    env = dict(os.environ, GOPROXY="off", GOSUMDB="off", GOWORK="off", GOENV="off",
               GONOPROXY="none", GOPRIVATE="", GOVCS="*:off", GOTELEMETRY="off",
               GOTOOLCHAIN="local", GOFLAGS="", CGO_ENABLED="0")
    subprocess.run(["go", "mod", "verify"], cwd=dest, env=env, check=True, stdout=subprocess.PIPE)
    subprocess.run(["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false",
                    "-o", binary, "./control"], cwd=dest, env=env, check=True)
    return binary
