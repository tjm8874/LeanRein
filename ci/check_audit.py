"""Gate 2A. Count the trusted implementation once and each review slice in full."""
import argparse
import json
import re
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GENERATED = {"internal/policy/constants_gen.go": "constants", "internal/policy/machines_gen.go": "machines"}
TOOLS = {"ci/go_ast_metrics.go", "scripts/check_go_ast_wiring.go"}
SQL_GEN_BEGIN = "-- BEGIN LEAN-GENERATED SSOT TRIGGERS"
SQL_GEN_END = "-- END LEAN-GENERATED SSOT TRIGGERS"


def count_human_sql_lines(src: str) -> int:
    """Count human-audited lines in db/schema.sql by excluding the single
    Lean-generated SSOT trigger block (verified byte-exact by leanrein-gen).
    Fails closed on missing, duplicated, inverted, or trailing-content markers."""
    lines = src.splitlines()
    begins = [i for i, ln in enumerate(lines) if ln.startswith(SQL_GEN_BEGIN)]
    ends = [i for i, ln in enumerate(lines) if ln.strip() == SQL_GEN_END]
    require(len(begins) == 1, f"db/schema.sql must contain exactly 1 '{SQL_GEN_BEGIN}' marker, found {len(begins)}")
    require(len(ends) == 1, f"db/schema.sql must contain exactly 1 '{SQL_GEN_END}' marker, found {len(ends)}")
    begin_idx, end_idx = begins[0], ends[0]
    require(begin_idx < end_idx, f"db/schema.sql SSOT trigger markers inverted ({begin_idx} >= {end_idx})")
    require(end_idx == len(lines) - 1, f"db/schema.sql contains {len(lines) - 1 - end_idx} trailing line(s) after '{SQL_GEN_END}'")
    return begin_idx


def verify_generated_go_files(root: Path = ROOT) -> set[str]:
    """Verify exact byte reproduction of every manifest-registered generated Go file."""
    for rel, kind in GENERATED.items():
        subprocess.run(
            ["spec/.lake/build/bin/leanrein-gen", "--check-go-" + kind, rel],
            cwd=root,
            check=True,
            stdout=subprocess.PIPE,
        )
    return set(GENERATED.keys())


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read_json(name):
    def unique(pairs):
        require(len(dict(pairs)) == len(pairs), f"duplicate keys in {name}")
        return dict(pairs)
    return json.loads((ROOT / name).read_text(), object_pairs_hook=unique)


def measure(units, inventory, tests):
    owner, sizes = {}, {}
    for name, spec in units.items():
        require(spec["files"] and spec["invariant"].strip(), f"{name}: empty scope")
        require(spec["regression"] in tests, f"{name}: missing regression {spec['regression']}")
        for dep in spec["requires"]:
            require(dep in units and dep != name, f"{name}: invalid contract {dep}")
        for path in spec["files"]:
            require(path not in owner, f"duplicate audit owner: {path}")
            owner[path] = name
        paths = spec["files"] + spec["also_review"]
        require(len(set(paths)) == len(paths), f"{name}: duplicate review path")
        require(set(paths) <= inventory.keys(), f"{name}: unknown path {set(paths)-inventory.keys()}")
        sizes[name] = sum(inventory[p] for p in paths)
        require(sizes[name] <= 2000, f"{name}: review scope {sizes[name]} > 2000")
    require(owner.keys() == inventory.keys(), f"unclassified implementation: {inventory.keys()-owner.keys()}")
    total = sum(inventory.values())
    require(total <= 15000, f"trusted implementation {total} > 15000")
    return total, sizes


def check_db(metrics, limits):
    for item in metrics:
        path = item["path"]
        require(not item.get("error"), f"{path}: {item.get('error')}")
        if path.startswith("internal/store/"):
            continue
        for symbol, count in item["db_access"].items():
            require(count <= limits.get(path, {}).get(symbol, 0),
                    f"new direct DB access: {path} {symbol} ({count})")


def affected(units, paths):
    direct = {name for name, spec in units.items() if paths.intersection(spec["files"] + spec["also_review"])}
    known = {p for spec in units.values() for p in spec["files"]}
    # A change to assumptions (e.g. generated guards or CI) needs broad review.
    if paths - known:
        return sorted(units)
    while True:
        parents = {n for n, spec in units.items() if direct.intersection(spec["requires"])}
        if parents <= direct:
            return sorted(direct)
        direct |= parents


def audit():
    paths = {}
    tests = set()
    for p in ROOT.rglob("*"):
        rel = p.relative_to(ROOT).as_posix()
        if rel.startswith((".git/", "spec/.lake/", "dist/")) or not p.is_file():
            continue
        if p.suffix != ".go" and not rel.startswith(("web/", "db/")):
            continue
        require(not p.is_symlink(), f"source symlink: {rel}")
        src = p.read_text(encoding="utf-8")
        if rel.endswith("_test.go"):
            tests.update(re.findall(r"^func (Test\w+)\(", src, re.M))
        elif rel in TOOLS:
            require(src.startswith("//go:build ignore\n") and "\npackage main\n" in src,
                    f"unverified tool exclusion: {rel}")
        elif rel not in GENERATED:
            if rel == "db/schema.sql":
                paths[rel] = count_human_sql_lines(src)
            else:
                paths[rel] = len(src.splitlines())
    verify_generated_go_files(ROOT)
    subprocess.run(
        ["spec/.lake/build/bin/leanrein-gen", "--check-sql-triggers", "db/schema.sql"],
        cwd=ROOT,
        check=True,
        stdout=subprocess.PIPE,
    )
    units = read_json("ci/audit_units.json")
    total, sizes = measure(units, paths, tests)
    go = sorted(p for p in paths if p.endswith(".go"))
    with tempfile.TemporaryDirectory() as tmp:
        exe = str(Path(tmp) / "metrics")
        subprocess.run(["go", "build", "-o", exe, "ci/go_ast_metrics.go"], cwd=ROOT, check=True)
        metrics = json.loads(subprocess.check_output([exe, *go], cwd=ROOT))
    require([m["path"] for m in metrics] == go, "incomplete AST inventory")
    check_db(metrics, read_json("ci/db_access_limit.json"))
    return units, dict(total=total, go=sum(paths[p] for p in go),
                       sql=sum(v for p,v in paths.items() if p.startswith("db/")),
                       web=sum(v for p,v in paths.items() if p.startswith("web/")), units=sizes)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--changed", nargs="+", help="repo-relative paths for impact analysis")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    catalog, report = audit()
    if args.changed:
        report["affected"] = affected(catalog, set(args.changed))
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"[Gate 2A] {report['total']}/15000 (Go {report['go']}, SQL {report['sql']}, web {report['web']})")
        for key in report.get("affected", catalog):
            print(f"  {key}: {report['units'][key]}/2000  {catalog[key]['invariant']}")
