#!/usr/bin/env python3
"""Verify the Lean 4.36 JSON adaptation and materialize one pinned Lake dependency."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
REVISION = "fed8102bf2d68d7eb1b1ec6c784cc1e0126584b7"
REPOSITORY = "https://github.com/leanprover/leansqlite.git"
SKIP = {".git", ".lake", ".DS_Store", "__pycache__"}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verify_wire():
    prefix = Path(subprocess.check_output(["lean", "--print-prefix"], cwd=ROOT, text=True).strip())
    wire = ROOT / "Wire"
    records = {}
    for name in ("Basic", "Parser", "Printer"):
        src = (prefix / "src/lean/Lean/Data/Json" / f"{name}.lean").read_text(encoding="utf-8")
        data = src.replace("public import Lean.Data.Json.Basic", "public import Wire.Basic")
        data = data.replace("public import Lean.Data.Format", "public import Init")
        data = data.replace("namespace Lean.Json.Parser", "namespace Wire.Json.Parser")
        data = data.replace("namespace Lean\n", "namespace Wire\n").replace("end Lean\n", "end Wire\n")
        data = data.replace("Lean.Json :=", "Wire.Json :=")
        if name == "Printer":
            data = data.replace("namespace Wire\n", "open Std\nnamespace Wire\n")
        data = "-- Adapted for LeanRein v2. Module paths, namespace and formatting imports changed only.\n" + data
        if (wire / f"{name}.lean").read_bytes() != data.encode():
            raise ValueError(f"Wire/{name}.lean differs from the pinned adaptation")
        records[name] = {"original": digest(src.encode()), "local": digest(data.encode())}
    if records != json.loads((wire / "manifest.json").read_bytes()):
        raise ValueError("Lean JSON source digest mismatch")
    if (wire / "LICENSE").read_bytes() != (prefix / "LICENSE").read_bytes().rstrip(b"\n") + b"\n":
        raise ValueError("Lean license mismatch")


def check_dependency(root):
    expected, = json.loads((ROOT / "lean-native.json").read_bytes())["dependencies"]
    inventory = {}

    def scan(folder):
        for path in folder.iterdir():
            if path.name in SKIP:
                continue
            if path.is_symlink():
                raise ValueError("unexpected dependency symlink")
            if path.is_dir():
                scan(path)
            elif path.is_file():
                inventory[path.relative_to(root).as_posix()] = digest(path.read_bytes())
            else:
                raise ValueError("unexpected dependency file type")

    if root.is_symlink():
        raise ValueError("unexpected dependency symlink")
    scan(root)
    tree = digest(json.dumps(inventory, sort_keys=True, separators=(",", ":")).encode())
    if tree != expected["sha256"]:
        raise ValueError("LeanSQLite tree differs from lean-native.json")


def dependency(offline):
    vendor = ROOT / "vendor"
    if vendor.is_symlink():
        raise ValueError("unexpected vendor symlink")
    target = vendor / "leansqlite"
    if target.exists():
        check_dependency(target)
        return
    if offline:
        raise ValueError("missing vendor/leansqlite in offline mode")
    vendor.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=vendor) as tmp:
        clone = Path(tmp) / "source"
        subprocess.run(["git", "-c", "core.autocrlf=false", "-c", "advice.detachedHead=false",
                        "clone", "--depth=1", "--branch", "v4.36.0", REPOSITORY, clone], check=True)
        rev = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=clone, text=True).strip()
        if rev != REVISION:
            raise ValueError("unexpected LeanSQLite commit")
        check_dependency(clone)
        staged = Path(tmp) / "staged"
        shutil.copytree(clone, staged, ignore=shutil.ignore_patterns(*SKIP))
        check_dependency(staged)
        staged.rename(target)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true", help="only verify already installed sources")
    args = parser.parse_args()
    verify_wire()
    dependency(args.offline)
    print("LeanRein native inputs verified, LeanSQLite " + REVISION)
