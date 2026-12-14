#!/usr/bin/env python3
"""Compare the v1 Go control and v2 Lean service on deterministic loopback input."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import shutil
import sys
import tempfile

from build_control import RELEASE, RELEASE_DIGEST, REVISION, SOURCE_DIGEST, build_control
from scenario import (CASES, COST, COST_CASES, GENERATED, INPUT, LIMIT, LOW_LIMIT, MAX_TOKENS,
                      MODEL, OUTPUT, PROMPT, RESERVE, equal)
import v1
import v2


def sha256(path):
    with path.open("rb") as src:
        digest = hashlib.sha256()
        for block in iter(lambda: src.read(1 << 20), b""):
            digest.update(block)
        return digest.hexdigest()


def compare(root, lean, include_release):
    control = build_control(root / "build", REVISION if include_release else None)
    report = {
        "schema": "leanrein.comparison.v1",
        "host": {"system": platform.system(), "machine": platform.machine()},
        "fixture": {"model": MODEL, "prompt": PROMPT, "output": OUTPUT, "max_tokens": MAX_TOKENS,
                    "input_tokens": INPUT, "output_tokens": GENERATED, "cost_micro_usd": COST,
                    "reserve_micro_usd": RESERVE, "budget_micro_usd": LIMIT,
                    "denied_budget_micro_usd": LOW_LIMIT, "cost_cases_micro_usd": COST_CASES},
        "go_v1": {"revision": REVISION, "source_sha256": SOURCE_DIGEST,
                  "binary_sha256": sha256(control), "provider_format": "json"},
    }
    targets = [("go_v1", v1, control)]
    if include_release:
        tagged = build_control(root / "release-build", RELEASE)
        targets.append(("go_v1_19_0", v1, tagged))
        report["go_v1_19_0"] = {"revision": RELEASE, "source_sha256": RELEASE_DIGEST,
                                "binary_sha256": sha256(tagged)}
    if lean:
        # Every restart must exercise the same executable even if a separate
        # build updates the original path during the comparison.
        frozen = root / "leanrein"
        shutil.copyfile(lean, frozen)
        frozen.chmod(0o700)
        targets.append(("lean_v2", v2, frozen))
        report["lean_v2"] = {"binary_sha256": sha256(frozen), "provider_format": "sse"}
    for name, adapter, binary in targets:
        for mode in CASES:
            state = root / (name + "-" + mode)
            state.mkdir(mode=0o700)
            print(f"{name} {mode}", file=sys.stderr, flush=True)
            report[name][mode] = adapter.scenario(binary, state, mode)
    if include_release:
        tag = report["go_v1_19_0"]
        for case in CASES:
            equal(tag.pop(case), report["go_v1"][case], "v1.19.0 tag vs checkout " + case)
        tag["identical_to_go_v1"] = list(CASES)
    if lean:
        go, native = report["go_v1"], report["lean_v2"]
        for case in CASES:
            equal(go[case]["provider_calls"], native[case]["provider_calls"], case + " calls")
        equal(go["success"]["provider_result"]["content"], native["success"]["final"]["text"],
              "successful model response")
        for key in ("status", "spent_micro_usd", "reserved_micro_usd"):
            equal(go["success"]["restart"][key], native["success"]["restart"][key],
                  "post-restart " + key)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--lean-bin", type=Path, help="path to the native leanrein executable")
    mode.add_argument("--go-only", action="store_true", help="check only the reference")
    parser.add_argument("--include-release", action="store_true",
                        help="build 567d108 and v1.19.0 from local Git objects")
    parser.add_argument("--output", type=Path, help="write JSON here instead of stdout")
    args = parser.parse_args()
    lean = args.lean_bin.resolve(strict=True) if args.lean_bin else None
    with tempfile.TemporaryDirectory(prefix="leanrein-compare-") as tmp:
        report = compare(Path(tmp).resolve(), lean, args.include_release)
    data = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.write_text(data, encoding="utf-8")
    else:
        sys.stdout.write(data)


if __name__ == "__main__":
    main()
