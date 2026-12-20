"""Local release bundle promotion. The exclusive journal survives failed attempts."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile

ASSETS = ("leanrein-darwin-arm64", "leanrein-linux-amd64", "leanrein-linux-arm64",
          "leanrein-windows-amd64.exe", "leanrein-windows-arm64.exe")
FILES = ASSETS + ("SHA256SUMS.txt", "PROVENANCE.json")
STAGES = ("proposed", "admitted", "dispatched", "externally_verified", "reconciled", "promoted")


def digest(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("expected a regular release file")
    with path.open("rb") as f:
        h = hashlib.sha256()
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
        return h.hexdigest()


def verify_bundle(root, tag, commit, hashes):
    if {p.name for p in root.iterdir()} != set(FILES):
        raise ValueError("bundle inventory mismatch")
    for name in FILES:
        hashes[name] = digest(root / name)
    doc = json.loads((root / "PROVENANCE.json").read_bytes())
    if (doc["tag"], doc["source_commit"]) != (tag, commit) or set(doc["assets"]) != set(ASSETS):
        raise ValueError("release identity mismatch")
    for name in ASSETS:
        a = doc["assets"][name]
        if (a["sha256"] != hashes[name] or a["bytes"] != (root / name).stat().st_size
                or a["vcs_revision"] != commit or a["vcs_modified"] is not False):
            raise ValueError(f"unverified build: {name}")
    if (root / "SHA256SUMS.txt").read_bytes() != "".join(
            f"{hashes[name]}  {name}\n" for name in ASSETS).encode():
        raise ValueError("checksum manifest mismatch")


def promote(source, dist, tag, commit):
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:[-+][\w.-]+)?", tag) or not re.fullmatch("[0-9a-f]{40}", commit):
        raise ValueError("invalid release identity")
    dist.mkdir(exist_ok=True)
    final = dist / f"release_{tag}"
    # No automatic retry after a timeout, ambiguous rename, or existing publication.
    with (dist / f"release_{tag}.jsonl").open("x", encoding="utf-8") as log:
        completed = []

        def record(stage, **evidence):
            if stage != "review_required" and stage != STAGES[len(completed)]:
                raise ValueError("out of sequence")
            entry = dict(stage=stage, tag=tag, commit=commit, **evidence)
            log.write(json.dumps(entry, sort_keys=True) + "\n")
            log.flush()
            os.fsync(log.fileno())
            completed.append(stage)

        record("proposed", destination=final.name)
        expected, observed = {}, {}
        try:
            if os.path.lexists(final):
                raise FileExistsError("release already exists")
            verify_bundle(source, tag, commit, expected)
            record("admitted", expected=expected)
            staging = Path(tempfile.mkdtemp(prefix=f".{tag}-", dir=dist))
            record("dispatched", staging=staging.name)
            for name in FILES:
                shutil.copyfile(source / name, staging / name)
                (staging / name).chmod(0o755 if name in ASSETS else 0o644)
            for name in FILES:
                observed[name] = digest(staging / name)
            if observed != expected:
                raise ValueError("copy verification failed")
            verified_id = hashlib.sha256(json.dumps(observed, sort_keys=True).encode()).hexdigest()
            record("externally_verified", observed=observed, receipt=verified_id)
            # Separate publication decision over the staged provenance and checksums.
            observed = {}
            verify_bundle(staging, tag, commit, observed)
            if observed != expected or os.path.lexists(final):
                raise ValueError("staging or destination changed")
            gate = "clean-tag-five-assets-v1"
            record("reconciled", verified=verified_id, approver=gate)
            staging.rename(final)
            record("promoted", verified=verified_id, approver=gate, destination=final.name)
        except Exception as exc:
            record("review_required", after=completed[-1], reason=type(exc).__name__,
                   expected=expected, observed=observed,
                   differences=[k for k in expected if expected[k] != observed.get(k)])
            raise


if __name__ == "__main__":
    promote(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4])
