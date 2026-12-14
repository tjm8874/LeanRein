#!/usr/bin/env bash
# LeanRein Pure-Go Gate Verifier (Gate 2A-D Bloat/License/5-Target/Lean/PWA, Gate 3-5 Unit/ABBA/Red-Team)
set -euo pipefail

export PATH="$HOME/.local/bin:$PATH"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "=== [Go Gate 2A] Trusted implementation (<= 15,000), review units (<= 2,000), handwritten Go (<= 500L/file), test LOC (advisory) & direct deps (<= 20, 0 LLM SDKs) ==="
python3 ci/test_audit.py
python3 ci/test_go_test_coverage.py
python3 ci/check_audit.py
python3 ci/check_clients.py
python3 - <<'PY'
import pathlib, subprocess, sys

root = pathlib.Path(".")
sys.path.insert(0, str((root / "ci").resolve()))
from check_audit import verify_generated_go_files

verified_gen = verify_generated_go_files(root)
go_files = [p for p in sorted(root.rglob("*.go")) if ".git" not in p.parts and "dist" not in p.parts and ".lake" not in p.parts]
assert go_files, "No .go files found"
prod_loc = 0
test_loc = 0
prod_files = 0
test_files = 0
max_lines = 0
max_file = ""
gen_summary = []
for p in go_files:
    rel = p.relative_to(root).as_posix()
    lines = len(p.read_text(encoding="utf-8").splitlines())
    if p.name.endswith("_test.go"):
        test_loc += lines
        test_files += 1
        if lines > 500:
            print(f"[Go Gate 2A] WARNING: {rel} has {lines} test lines, consider splitting at 500.")
        continue
    prod_loc += lines
    prod_files += 1
    if rel in verified_gen:
        # Verified roundtrip-checked generated Go (#172): exempt from 500L human readability cap,
        # guarded by a dedicated runaway cap instead.
        assert lines <= 2500, f"Verified generated Go {rel} exceeds 2500-line runaway cap ({lines} lines)"
        gen_summary.append(f"{p.name}={lines}L")
        continue
    if lines > max_lines:
        max_lines, max_file = lines, str(p)
    assert lines <= 500, f"{p} exceeds 500-line per-file limit ({lines} lines)"

gomod = (root / "go.mod").read_text(encoding="utf-8")
for forbidden in ["charmbracelet/fantasy", "charmbracelet/crush", "mattn/go-sqlite3", "hashicorp/go-plugin", "openai-go", "anthropic-sdk-go"]:
    assert forbidden not in gomod, f"Forbidden dependency {forbidden} found in go.mod"

mods = subprocess.check_output(
    ["go", "list", "-m", "-f", "{{if and (not .Main) (not .Indirect)}}{{.Path}}{{end}}", "all"],
    text=True,
).splitlines()
direct_deps = [m.strip() for m in mods if m.strip()]
assert len(direct_deps) <= 20, f"Direct dependencies ({len(direct_deps)}) exceed cap of 20: {direct_deps}"
print(
    f"[Go Gate 2A] OK: {prod_files} non-test Go files ({prod_loc} gross LOC), "
    f"{test_files} test Go files ({test_loc} LOC), "
    f"max handwritten non-test file {max_file}={max_lines}L <=500L (verified generated: {', '.join(gen_summary)}), "
    f"{len(direct_deps)} direct dep(s) {direct_deps}, 0 external LLM SDKs."
)
PY

echo "=== [Go Gate 2B] All 5 Tier-1 Pure-Go (CGO_ENABLED=0) Static Binary Builds (<= 30 MiB) & Cold Start (<= 50 ms) ==="
mkdir -p "$ROOT_DIR/dist"
TARGETS=(
  "darwin/arm64"
  "linux/amd64"
  "linux/arm64"
  "windows/amd64"
  "windows/arm64"
)
for tgt in "${TARGETS[@]}"; do
  goos="${tgt%%/*}"
  goarch="${tgt##*/}"
  ext=""
  [[ "$goos" == "windows" ]] && ext=".exe"
  out="$ROOT_DIR/dist/leanrein-${goos}-${goarch}${ext}"
  CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" go build -trimpath -ldflags="-s -w" -o "$out" ./cmd/leanrein
  bytes="$(wc -c <"$out" | tr -d ' ')"
  mib="$(python3 -c "print(f'{$bytes / 1048576:.2f}')")"
  if (( bytes > 31457280 )); then
    echo "ERROR: $out exceeds 30 MiB cap ($bytes bytes / $mib MiB)" >&2
    exit 1
  fi
  echo "  [OK] $tgt -> ${mib} MiB (<= 30.00 MiB)"
done

HOST_BIN="$ROOT_DIR/dist/leanrein-$(go env GOOS)-$(go env GOARCH)"
cp "$HOST_BIN" "$ROOT_DIR/leanrein"
python3 - "$HOST_BIN" <<'PY'
import subprocess, sys, time
bin_path = sys.argv[1]
subprocess.run([bin_path, "version"], capture_output=True, text=True, check=True)
times = []
for _ in range(20):
    t0 = time.perf_counter()
    subprocess.run([bin_path, "version"], capture_output=True, text=True, check=True)
    times.append((time.perf_counter() - t0) * 1000.0)
times.sort()
p95 = times[18]
assert p95 <= 50.0, f"Startup p95 {p95:.2f}ms exceeds 50ms budget"
print(f"[Go Gate 2B] OK: host binary startup median={times[10]:.2f}ms, p95={p95:.2f}ms (<= 50ms).")
PY

echo "=== [Go Gate 2C] Lean 4 Catalog + Verification Receipt -> HTTP API v1 Boundary Coverage (#52) ==="
python3 - <<'PY'
import json, pathlib, re

lean_catalog = pathlib.Path("spec/LeanRein.lean").read_text(encoding="utf-8")
theorems = re.findall(r'declName\s*:=\s*"(LeanRein\.[A-Za-z0-9_.]+)"', lean_catalog)
assert len(theorems) >= 34, f"Expected >=34 cataloged Lean theorems, found {len(theorems)}"

receipt = json.loads(pathlib.Path("ci/verification_receipt.json").read_text(encoding="utf-8"))
assert receipt.get("kernel_verdict") == "PROVEN", f"Receipt verdict not PROVEN: {receipt}"
assert receipt.get("cataloged_theorems_proven") == len(theorems), "Receipt count drift"

api_tests = "\n".join(p.read_text(encoding="utf-8") for p in sorted(pathlib.Path("internal/api").glob("*_test.go")))
missing = [thm for thm in theorems if thm not in api_tests]
assert not missing, f"Lean theorems missing from internal/api/*_test.go HTTP boundary suite: {missing}"
print(f"[Go Gate 2C] OK: all {len(theorems)}/{len(theorems)} Lean 4 theorems proven (receipt=PROVEN) & referenced by internal/api tests. References alone do not prove runtime coverage.")
PY

echo "=== [Go Gate 2D] Decoupled Web/Mobile PWA Budget (<= 3,000 LOC, <= 200 KB) & DOM XSS Sink Guard ==="
python3 - <<'PY'
import pathlib

web_dir = pathlib.Path("web")
web_files = [p for p in sorted(web_dir.rglob("*")) if p.is_file()]
assert web_files, "web/ directory contains no PWA files"
loc = sum(len(p.read_text(encoding="utf-8").splitlines()) for p in web_files)
total_bytes = sum(p.stat().st_size for p in web_files)
assert loc <= 3000, f"Web PWA LOC {loc} exceeds 3,000 limit"
assert total_bytes <= 204800, f"Web PWA bundle {total_bytes} bytes exceeds 200 KiB limit"

for js in web_dir.rglob("*.js"):
    src = js.read_text(encoding="utf-8")
    for sink in ["innerHTML", "outerHTML", "document.write", "eval("]:
        assert sink not in src, f"Dangerous DOM XSS sink '{sink}' found in {js}"
print(f"[Go Gate 2D] OK: {len(web_files)} PWA files, {loc} LOC (<=3000), {total_bytes/1024:.2f} KiB (<=200 KiB), 0 dangerous DOM XSS sinks.")
PY

echo "=== [Go Gate 2E] Source-Generated Core API Reference & Go-AST <-> OpenAPI <-> PWA Zero-Drift Check ==="
python3 "$ROOT_DIR/scripts/gen_core_api_reference.py" --check
echo "=== [Go Gate 2F] Production Policy & Lean Cliff Constant Wiring Check (#106) ==="
python3 "$ROOT_DIR/scripts/check_policy_wiring.py"
echo "=== [Go Gate 2G] Issue-Bound Verification Contracts Check ==="
python3 "$ROOT_DIR/scripts/verify_issue_close.py" --check-red-on-base

echo "=== [Go Gates 3-5A] Pure-Go Unit, Seatbelt Sandbox, Lean API Boundary, Gate 4 ABBA & Gate 5A Red-Team ==="
CGO_ENABLED=0 go test -v ./...

echo "=== [Go Gate 5B] Out-of-Process Black-Box Binary, 72-Op OpenAPI v1 Matrix, Concurrency, MCP & WebCrypto PWA E2E ==="
python3 "$ROOT_DIR/tests/e2e_blackbox_gate5.py" "$HOST_BIN"

echo "=== ALL LEANREIN PHASE 1-3 GO GATES (GATES 0-5) PASSED ==="
