#!/usr/bin/env python3
"""Assemble the Linux release from the verified binary, without relinking or stripping it."""
import argparse
import gzip
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tarfile
import tomllib

from verify import FACTORY, ROOT, REPO, digest, require


def output(args, directory=REPO):
    return subprocess.check_output(args, cwd=directory, text=True).strip()


def git(*args):
    return output(["git", *args])


def license_bundle():
    prefix = Path(output(["lean", "--print-prefix"], ROOT))
    notices = [
        ("LeanRein", REPO / "LICENSE"),
        ("Lean runtime and adapted JSON modules in Wire", ROOT / "Wire/LICENSE"),
        ("Lean toolchain third-party notices", prefix / "LICENSES"),
        ("LeanSQLite including SQLite " + sqlite_version(), ROOT / "vendor/leansqlite/LICENSE"),
    ]
    intro = (ROOT / "DEPENDENCIES.md").read_text()
    return intro + "".join(f"\n\n--- {title} ---\n\n{path.read_text()}" for title, path in notices)


def sqlite_version():
    header = (ROOT / "vendor/leansqlite/bindings/sqlite3.h").read_text()
    return re.search(r'^#define SQLITE_VERSION\s+"([^"]+)"', header, re.M).group(1)


def linux_dependencies(exe):
    prefix = exe.read_bytes()[:20]
    require(prefix[:6] == b"\x7fELF\x02\x01" and prefix[18:20] == b">\x00", "expected ELF x86-64")
    dynamic = output(["readelf", "-d", exe])
    versions = output(["readelf", "--version-info", exe])
    libraries = re.findall(r"\(NEEDED\).*?\[(.*?)\]", dynamic)
    search = re.findall(r"\((?:RUNPATH|RPATH)\).*?\[(.*?)\]", dynamic)
    print(f"libraries={libraries} search={search}")
    require(not any("lean" in lib.lower() or "sqlite" in lib.lower() or "/" in lib
                    for lib in libraries), "unexpected external Lean or SQLite runtime")
    require(not any(any(s in path for s in ("/home/", "/tmp/", ".lake", ".elan")) for path in search),
            "build directory embedded in dynamic lookup")
    glibc = sorted(set(re.findall(r"GLIBC_(\d+\.\d+(?:\.\d+)?)", versions)),
                   key=lambda v: tuple(map(int, v.split("."))))
    return {"needed": libraries, "search": search, "max_glibc_symbol_version": glibc[-1] if glibc else None}


def archive(target, epoch, files):
    with target.open("xb") as raw, gzip.GzipFile(fileobj=raw, filename="", mode="wb", mtime=epoch) as z:
        with tarfile.open(mode="w", fileobj=z) as tar:
            for name, path in files.items():
                info = tar.gettarinfo(str(path), arcname=name)
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                info.mode = 0o755 if name == "leanrein" else 0o644
                info.mtime = epoch
                with path.open("rb") as data:
                    tar.addfile(info, data)


def package(work):
    require(platform.system() == "Linux" and platform.machine() == "x86_64", "requires Linux amd64")
    require(not git("status", "--porcelain"), "release checkout changed")
    commit = git("rev-parse", "HEAD")
    require(os.getenv("GITHUB_SHA", commit) == commit, "unexpected checkout commit")
    version = tomllib.loads((ROOT / "lakefile.toml").read_text())["version"]
    tag = "v" + version
    name = "leanrein-" + tag + "-linux-amd64"
    if os.getenv("GITHUB_REF_TYPE") == "tag":
        require(os.environ["GITHUB_REF_NAME"] == tag, "tag/version mismatch")
    receipt = json.loads((work / "checked/receipt.json").read_bytes())
    tests = json.loads((work / "runtime-tests.json").read_bytes())
    comparison = json.loads((work / "v1-v2-comparison.json").read_bytes())
    exe = work / "checked/bin/leanrein"
    sha = digest(exe)
    require(sha == receipt["binary"]["sha256"] == tests["ledger"]["lean_sha256"] ==
            tests["api"]["sha256"] == comparison["lean_v2"]["binary_sha256"], "digest mismatch")
    require(receipt["status"] == tests["api"]["status"] == tests["ledger"]["result"] == "PASS",
            "missing passing evidence")
    require(receipt["checker"] == FACTORY["checker"], "checker mismatch")
    for path, expected in receipt["inputs"].items():
        require(digest(ROOT / path) == expected, "source differs from receipt")
    dest = work / "release"
    dest.mkdir()
    shipped = dest / name
    shutil.copy(exe, shipped)
    require(digest(shipped) == sha, "copy differs from verified binary")
    require(output([shipped, "version"], dest) == "LeanRein " + version, "wrong binary version")
    require(json.loads((ROOT / "openapi.v2.json").read_bytes())["info"]["version"] == version,
            "OpenAPI version mismatch")
    for origin, target in [(work / "checked/receipt.json", "lean-native-receipt.json"),
                           (work / "runtime-tests.json", "runtime-tests.json"),
                           (work / "v1-v2-comparison.json", "v1-v2-comparison.json"),
                           (ROOT / "openapi.v2.json", "openapi.v2.json")]:
        shutil.copy(origin, dest / target)
    (dest / "NOTICES.txt").write_text(license_bundle())
    archive(dest / (name + ".tar.gz"), int(git("show", "-s", "--format=%ct", "HEAD")), {
        "leanrein": shipped, "NOTICES.txt": dest / "NOTICES.txt", "openapi.v2.json": dest / "openapi.v2.json",
        "README.md": ROOT / "README.md", "README.ja.md": ROOT / "README.ja.md",
        "DEPENDENCIES.md": ROOT / "DEPENDENCIES.md"})
    provenance = {
        "schema": "leanrein.native.build.v1", "source_commit": commit, "source_tree": git("rev-parse", "HEAD^{tree}"),
        "version": version, "workflow_run": os.getenv("GITHUB_RUN_ID"), "attempt": os.getenv("GITHUB_RUN_ATTEMPT"),
        "platform": "linux-amd64", "lean": output(["lean", "--version"], ROOT), "factory": FACTORY,
        "sqlite": sqlite_version(), "binary": name, "elf": linux_dependencies(shipped),
        "scope": "Lean application with SQLite FFI. CI uses loopback peers. See receipt for proof boundaries.",
        "artifacts": {p.name: {"sha256": digest(p), "bytes": p.stat().st_size} for p in sorted(dest.iterdir())},
    }
    (dest / "PROVENANCE.json").write_text(json.dumps(provenance, indent=2) + "\n")
    sums = "".join(f"{digest(p)}  {p.name}\n" for p in sorted(dest.iterdir()))
    (dest / "SHA256SUMS.txt").write_text(sums)
    print(sums)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    package(parser.parse_args().work.resolve())
