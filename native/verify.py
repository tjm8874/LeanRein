#!/usr/bin/env python3
"""Run Lean Native and all offline controls on the exact binary in its receipt."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent
FACTORY = json.loads((ROOT / "factory.lock.json").read_bytes())


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def driver(name, *options):
    return [sys.executable, "-B", ROOT / name, *options]


def run_test(name, *options):
    result = subprocess.check_output(driver(name, *options), cwd=REPO, timeout=300)
    return json.loads(result)


def verify(factory, out):
    scripts = factory.resolve() / "scripts"
    for name, expected in FACTORY["checker"].items():
        require(digest(scripts / name) == expected, f"Factory hash mismatch for {name}")
    out.mkdir(parents=True)
    checked = out / "checked"
    subprocess.run(driver("bootstrap.py", "--offline"), cwd=REPO, check=True)
    subprocess.run([sys.executable, "-B", scripts / "check_lean_native.py", "--project", ROOT,
                    "--out", checked], cwd=REPO, check=True, timeout=900)
    receipt = json.loads((checked / "receipt.json").read_bytes())
    binary = checked / "bin/leanrein"
    sha = digest(binary)
    require(receipt["mode"] == "lean-native" and receipt["status"] == "PASS" and
            receipt["checker"] == FACTORY["checker"] and receipt["binary"]["sha256"] == sha,
            "incomplete Factory receipt")
    # Keep the diagnostic CLI from being the only path to these rules.
    paths = {r["rule"]: r["ir_path"] for r in receipt["audit"]["rules"]}
    for name in ("reserve", "dispatchable", "permitted", "tokenBill", "rateBill"):
        require("LeanRein.Api.serve" in paths["LeanRein.Policy." + name],
                f"missing server path to {name}")
    for name in ("outcome", "post"):
        require("LeanRein.Store.recover" in paths["LeanRein.Policy." + name],
                f"missing recovery path to {name}")
    for path, expected in receipt["inputs"].items():
        require(digest(ROOT / path) == expected, f"input drift at {path}")
    subprocess.run(["lake", "build", "provider_test"], cwd=ROOT, check=True, timeout=600)
    provider = run_test("test_provider/run.py", "--binary", ROOT / ".lake/build/bin/provider_test")
    api = run_test("test_runtime/api.py", "--lean-bin", binary)
    ledger = run_test("test_runtime/ledger.py", "--lean-bin", binary)
    comparison = run_test("comparison/compare.py", "--lean-bin", binary, "--include-release")
    require(sha == digest(binary) == api["sha256"] == ledger["lean_sha256"] ==
            comparison["lean_v2"]["binary_sha256"], "tested different binaries")
    require(api["status"] == ledger["result"] == "PASS" and
            len(comparison["go_v1_19_0"]["identical_to_go_v1"]) == 7, "missing evidence")
    tests = {"api": api, "ledger": ledger, "provider_driver": provider,
             "provider_scope": "Separate Lean driver on the same sources, deterministic loopback peers.",
             "model_scope": "Synthetic responses. No paid traffic or real-model inference in CI."}
    for name, evidence in (("runtime-tests", tests), ("v1-v2-comparison", comparison)):
        (out / f"{name}.json").write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + "\n",
                                        encoding="utf-8")
    print(f"PASS {sha} {binary.stat().st_size} bytes, {len(paths)} compiled rule paths, "
          f"{provider['loopback_cases']} provider operations, {len(ledger['cases'])} ledger scenarios")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--factory", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="new directory outside the checkout")
    args = parser.parse_args()
    verify(args.factory, args.out.resolve())
