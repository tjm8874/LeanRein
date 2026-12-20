#!/usr/bin/env bash
# LeanRein Clean-Tag Reproducible Release Builder & Provenance Verifier (#99)
# Usage: bash scripts/release_verified.sh <vX.Y.Z>
set -euo pipefail

TAG="${1:?Usage: bash scripts/release_verified.sh <vX.Y.Z>}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

TAG_SHA="$(git rev-parse "${TAG}^{commit}")"
WT_DIR="$(mktemp -d /tmp/leanrein_release_XXXXXX)"
trap 'rm -rf "$WT_DIR"' EXIT

echo "=== [Release Provenance] Clean clone checkout of ${TAG} (${TAG_SHA}) ==="
git clone --quiet --no-hardlinks "$ROOT_DIR" "$WT_DIR"
git -C "$WT_DIR" checkout --quiet --detach "$TAG_SHA"

OUT_DIR="$WT_DIR/.git/leanrein-release"
mkdir -p "$OUT_DIR"

TARGETS=(
  "darwin arm64 leanrein-darwin-arm64"
  "linux amd64 leanrein-linux-amd64"
  "linux arm64 leanrein-linux-arm64"
  "windows amd64 leanrein-windows-amd64.exe"
  "windows arm64 leanrein-windows-arm64.exe"
)

GO_VER="$(go version)"
BUILD_FLAGS="-trimpath -ldflags=-s -w"

for entry in "${TARGETS[@]}"; do
  read -r goos goarch outname <<<"$entry"
  outpath="$OUT_DIR/$outname"
  (
    cd "$WT_DIR"
    CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" \
      go build -buildvcs=true -trimpath -ldflags="-s -w" -o "$outpath" ./cmd/leanrein
  )
  # Verify embedded VCS metadata: exact tag commit SHA and clean (vcs.modified != true) (#99)
  META="$(go version -m "$outpath")"
  VCS_REV="$(echo "$META" | sed -n 's/.*vcs\.revision=//p' | head -n 1 | tr -d '[:space:]')"
  VCS_MOD="$(echo "$META" | sed -n 's/.*vcs\.modified=//p' | head -n 1 | tr -d '[:space:]')"
  if [[ "$VCS_REV" != "$TAG_SHA" ]]; then
    echo "ERROR: $outname vcs.revision=$VCS_REV != tag commit $TAG_SHA" >&2
    exit 1
  fi
  if [[ "$VCS_MOD" != "false" ]]; then
    echo "ERROR: $outname vcs.modified=$VCS_MOD (expected false / clean tag)" >&2
    exit 1
  fi
  echo "  [OK] $outname -> vcs.revision=${VCS_REV:0:12} vcs.modified=false"
done

(
  cd "$OUT_DIR"
  shasum -a 256 leanrein-darwin-arm64 leanrein-linux-amd64 leanrein-linux-arm64 leanrein-windows-amd64.exe leanrein-windows-arm64.exe > SHA256SUMS.txt
)

python3 - "$OUT_DIR" "$TAG" "$TAG_SHA" "$GO_VER" "$BUILD_FLAGS" "$WT_DIR/ci/verification_receipt.json" <<'PY'
import hashlib, json, pathlib, platform, sys, time

out_dir = pathlib.Path(sys.argv[1])
tag, tag_sha, go_ver, flags, receipt_path = sys.argv[2:7]
receipt_sha = hashlib.sha256(pathlib.Path(receipt_path).read_bytes()).hexdigest()
assets = {}
for line in (out_dir / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines():
    digest, name = line.split(None, 1)
    assets[name] = {
        "sha256": digest,
        "bytes": (out_dir / name).stat().st_size,
        "vcs_revision": tag_sha,
        "vcs_modified": False,
    }
prov = {
    "schema_version": "1.0.0",
    "predicate_type": "https://slsa.dev/provenance/v1",
    "tag": tag,
    "source_commit": tag_sha,
    "builder": f"{platform.system()}/{platform.machine()}",
    "go_toolchain": go_ver,
    "build_flags": flags,
    "cgo_enabled": 0,
    "verification_receipt_sha256": receipt_sha,
    "trust_boundary_note": "Formal proofs cover Lean 4 specs and go2lean-extracted Go models; Go compiler/linker semantic preservation is a separate build-supply-chain assumption.",
    "built_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "assets": assets,
}
(out_dir / "PROVENANCE.json").write_text(json.dumps(prov, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"[Release Provenance] OK: wrote {out_dir / 'PROVENANCE.json'} (5 clean binaries bound to {tag_sha[:12]}).")
PY

# Only a reconciled bundle becomes visible at the conventional release path.
python3 "$ROOT_DIR/scripts/release_effect.py" "$OUT_DIR" "$ROOT_DIR/dist" "$TAG" "$TAG_SHA"
