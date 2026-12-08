#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "=== [Gate 0] Trust Core Manifest & File Presence Check ==="
python3 - <<'PY'
import json, pathlib

root = pathlib.Path(".")
manifest = json.loads((root / "ci/gates_manifest.json").read_text(encoding="utf-8"))
assert manifest["product"] == "LeanRein"
assert manifest["schema_version"] == "0.9.5"
assert (root / "ci/trust_core.paths").is_file()
assert (root / "db/schema.sql").is_file()
assert (root / "spec/LeanRein.lean").is_file()
print("[Gate 0] OK: trust_core.paths & gates_manifest.json (LeanRein v0.9.5) verified.")
PY

echo "=== [Gate 1] Lean 4 Formal Proofs, Axiom Audit & Self-Documented JSON Drift Check ==="
(cd "$ROOT_DIR/spec" && lake build)
python3 "$ROOT_DIR/ci/check_lean_axioms.py"
(cd "$ROOT_DIR/spec" && lake exe leanrein-gen --check ../config/default.leanrein.json)

echo "=== [Gate 2] 6-Document Sync (README EN/JA + ARCHITECTURE JP/EN x MD/HTML), Theorem Reference & Slimness Check ==="
python3 - <<'PY'
import json, pathlib, re

root = pathlib.Path(".")
docs = [
    "README.md",
    "README.ja.md",
    "ARCHITECTURE.md",
    "ARCHITECTURE.html",
    "ARCHITECTURE.en.md",
    "ARCHITECTURE.en.html",
]
for d in docs:
    p = root / d
    assert p.is_file(), f"Missing required document: {d}"

en_readme = (root / "README.md").read_text(encoding="utf-8")
ja_readme = (root / "README.ja.md").read_text(encoding="utf-8")
jp_md = (root / "ARCHITECTURE.md").read_text(encoding="utf-8")
en_md = (root / "ARCHITECTURE.en.md").read_text(encoding="utf-8")
jp_html = (root / "ARCHITECTURE.html").read_text(encoding="utf-8")
en_html = (root / "ARCHITECTURE.en.html").read_text(encoding="utf-8")

# 0. README Policy Enforcement (plain-language <= 220 lines, 6 mandatory sections, EN/JA sync, no raw SQL)
expected_readme_sec = [str(i) for i in range(1, 7)]
for rname, rtxt, peer in [("README.md", en_readme, "README.ja.md"), ("README.ja.md", ja_readme, "README.md")]:
    rlines = len(rtxt.splitlines())
    assert rlines <= 220, f"{rname} exceeds 220-line plain-language cap ({rlines} lines)"
    assert "LeanRein" in rtxt and "v0.9.5" in rtxt, f"{rname} must state LeanRein and current version v0.9.5"
    assert peer in rtxt, f"{rname} must cross-link to {peer}"
    assert "ARCHITECTURE.md" in rtxt and "ARCHITECTURE.en.md" in rtxt, f"{rname} must link to ARCHITECTURE specs"
    assert "CREATE TRIGGER" not in rtxt and "CREATE TABLE" not in rtxt, f"{rname} must not contain raw SQL DDL"
    rsec = re.findall(r"^## (\d+)\.\s+", rtxt, flags=re.M)
    assert rsec == expected_readme_sec, f"{rname} must preserve the 6 mandatory README sections, got {rsec}"

# 1. Version & Product Name check across all 4 architecture docs
for name, txt in [("ARCHITECTURE.md", jp_md), ("ARCHITECTURE.en.md", en_md), ("ARCHITECTURE.html", jp_html), ("ARCHITECTURE.en.html", en_html)]:
    assert "LeanRein" in txt, f"{name} missing product name LeanRein"
    assert "v0.9.5" in txt, f"{name} missing version v0.9.5"
    for stale in ["v0.8.0", "v0.9.0", "v0.9.1", "v0.9.2", "v0.9.3", "v0.9.4"]:
        # Allow historical changelog line only if not claiming current version; easiest: forbid stale version in header/title
        first_25 = "\n".join(txt.splitlines()[:25])
        assert stale not in first_25, f"{name} header still contains stale version {stale}"

# 2. 12-Chapter structural parity across all 4 docs
jp_ch = re.findall(r"^## (\d+)\.\s+", jp_md, flags=re.M)
en_ch = re.findall(r"^## (\d+)\.\s+", en_md, flags=re.M)
expected_ch = [str(i) for i in range(1, 13)]
assert jp_ch == expected_ch, f"ARCHITECTURE.md chapters mismatch: {jp_ch}"
assert en_ch == expected_ch, f"ARCHITECTURE.en.md chapters mismatch: {en_ch}"

for name, htxt in [("ARCHITECTURE.html", jp_html), ("ARCHITECTURE.en.html", en_html)]:
    for i in range(1, 13):
        assert f'id="sec-{i}"' in htxt, f"{name} missing section anchor id=\"sec-{i}\""

# 3. Cross-language links check
assert "ARCHITECTURE.en.md" in jp_md, "ARCHITECTURE.md must link to ARCHITECTURE.en.md"
assert "ARCHITECTURE.md" in en_md, "ARCHITECTURE.en.md must link to ARCHITECTURE.md"
assert "ARCHITECTURE.en.html" in jp_html, "ARCHITECTURE.html must link to ARCHITECTURE.en.html"
assert "ARCHITECTURE.html" in en_html, "ARCHITECTURE.en.html must link to ARCHITECTURE.html"

# 4. Slimness & SSOT delegation check (no raw CREATE TRIGGER bloat in MD docs; <= 650 lines)
for name, mtxt in [("ARCHITECTURE.md", jp_md), ("ARCHITECTURE.en.md", en_md)]:
    lines = len(mtxt.splitlines())
    assert lines <= 650, f"{name} is too bloated ({lines} lines > 650); keep DDL/JSON in db/schema.sql & config/default.leanrein.json"
    assert "CREATE TRIGGER" not in mtxt, f"{name} must delegate raw SQL triggers to db/schema.sql"
    assert "db/schema.sql" in mtxt, f"{name} must reference db/schema.sql"
    assert "config/default.leanrein.json" in mtxt, f"{name} must reference config/default.leanrein.json"

# 5. Every theorem name cited as `LeanRein.<Module>.<thm>` in MD docs must exist in spec/LeanRein.lean catalog
lean_root = (root / "spec/LeanRein.lean").read_text(encoding="utf-8")
catalog_thms = set(re.findall(r'declName\s*:=\s*"([^"]+)"', lean_root))
assert len(catalog_thms) >= 20, f"Expected >=20 cataloged theorems, got {len(catalog_thms)}"
for name, mtxt in [("ARCHITECTURE.md", jp_md), ("ARCHITECTURE.en.md", en_md)]:
    cited = set(re.findall(r"LeanRein\.(?:ConfigSchema|AgentLoop|CapabilityRouter|BudgetLedger|SessionRun|ApprovalAcl|HashEdit)\.[a-z0-9_]+", mtxt))
    assert len(cited) >= 15, f"{name} cites too few Lean theorems ({len(cited)})"
    missing = cited - catalog_thms
    assert not missing, f"{name} cites unverified Lean theorems: {missing}"

# 6. Validate config/default.leanrein.json is valid JSON with 22 4-field leaves
cfg = json.loads((root / "config/default.leanrein.json").read_text(encoding="utf-8"))
assert cfg.get("schema_version") == "0.9.5", f"Expected schema_version 0.9.5, got {cfg.get('schema_version')}"
assert cfg.get("extensions") == {}, "Expected extensions: {}"
leaf_count = 0
for sec, items in cfg.items():
    if sec in ("schema_version", "extensions"):
        continue
    for k, leaf in items.items():
        assert set(leaf.keys()) == {"Description", "Range", "Default", "Setting"}, f"Malformed 4-field leaf {sec}.{k}"
        leaf_count += 1
assert leaf_count == 22, f"Expected 22 config leaves, got {leaf_count}"

# 7. Hygiene check: required governance files & zero leaked local paths / secrets across repo files
for gov in ["LICENSE", "CODEOWNERS", "CREDITS.md", ".gitignore", ".github/workflows/gates.yml"]:
    assert (root / gov).is_file(), f"Missing required governance file: {gov}"

leak_re = re.compile(r"(/Users/[A-Za-z0-9_-]+|/home/[A-Za-z0-9_-]+|gho_[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,})")
skip_prefixes = ("spec/.lake", ".git", "__pycache__")
for p in sorted(root.rglob("*")):
    if not p.is_file():
        continue
    rel = p.relative_to(root).as_posix()
    if rel.startswith(skip_prefixes) or rel.startswith("Review_") or rel.endswith(".pdf") or rel == "scripts/check_all_gates.sh":
        continue
    try:
        content = p.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        continue
    m = leak_re.search(content)
    assert not m, f"Hygiene leak detected in {rel}: {m.group(0)}"

print(
    f"[Gate 2] OK: 6 docs synchronized (README EN={len(en_readme.splitlines())}L/JA={len(ja_readme.splitlines())}L [6 sections <=220L]; "
    f"ARCH JP MD={len(jp_md.splitlines())}L/EN MD={len(en_md.splitlines())}L, JP HTML={len(jp_html.splitlines())}L/EN HTML={len(en_html.splitlines())}L [12 chapters]; "
    f"{len(catalog_thms)} verified Lean theorems)."
)
PY

echo "=== [Gate 3] SQLite 3 Kernel DDL & Adversarial Trigger Suite ==="
python3 "$ROOT_DIR/tests/sqlite_adversarial_test.py"

echo "=== ALL LEANREIN v0.9.5 GATES PASSED ==="
