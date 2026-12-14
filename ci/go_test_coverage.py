"""Compare cross-package Go statement coverage on a base commit and the checkout."""
import argparse
from collections import defaultdict
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MODULE = "github.com/tjm8874/LeanRein/"
BLOCK = re.compile(r"(.+):([0-9]+\.[0-9]+,[0-9]+\.[0-9]+) ([0-9]+) ([0-9]+)")
GO_ENV = dict(os.environ, CGO_ENABLED="0", GOWORK="off", GOTOOLCHAIN="local")


def counts(profile):
    """A block can appear once per test binary. Count its statements only once."""
    rows = iter(profile.splitlines())
    if next(rows, None) != "mode: atomic":
        raise ValueError("expected an atomic Go coverage profile")
    blocks = {}
    for row in rows:
        match = BLOCK.fullmatch(row)
        if not match:
            raise ValueError(f"invalid coverage record: {row!r}")
        file, span, size, executions = match.groups()
        key = (file, span)
        size = int(size)
        previous, hit = blocks.get(key, (size, False))
        if previous != size:
            raise ValueError(f"conflicting statement counts for {key}")
        blocks[key] = (size, hit or int(executions) > 0)

    packages = defaultdict(lambda: [0, 0])
    for (file, _), (size, hit) in blocks.items():
        if size:
            package = file.removeprefix(MODULE).rpartition("/")[0] or "."
            for name in (package, ""):
                packages[name][0] += size if hit else 0
                packages[name][1] += size
    if not packages:
        raise ValueError("no Go statements measured")
    return dict(packages)


def measure(root, profile):
    # The parity tests execute the Lean binaries built from this revision.
    subprocess.run(["lake", "--log-level=error", "build"], cwd=root / "spec", env=GO_ENV, check=True)
    subprocess.run(["go", "test", "-count=1", "-covermode=atomic", "-coverpkg=./...",
                    f"-coverprofile={profile}", "./..."], cwd=root, env=GO_ENV, check=True)
    packages = counts(profile.read_text(encoding="utf-8"))
    functions = subprocess.check_output(["go", "tool", "cover", f"-func={profile}"],
                                        cwd=root, env=GO_ENV, text=True).splitlines()
    # Cross-check the weighted total against Go's own one-decimal result.
    if not functions or not functions[-1].startswith("total:"):
        raise ValueError("missing go tool cover total")
    hit, total = packages[""]
    if functions[-1].split()[-1] != f"{100 * hit / total:.1f}%":
        raise ValueError("statement counts disagree with go tool cover")
    return packages, functions[:-1]


def summary(base, before, after, functions, platform):
    def rate(pair):
        return 100 * pair[0] / pair[1]

    def cell(pair):
        return f"{rate(pair):.2f}% ({pair[0]:,}/{pair[1]:,})" if pair else "—"

    lines = ["## Go の文カバレッジ", "",
             f"比較元は `{base[:12]}` です。両方とも `{platform}` で計測しました。",
             "括弧内は実行した文数 / 対象の文数です。増減は合否に使いません。", "",
             "| パッケージ | 比較元 | 検証対象 | 差（ポイント） |",
             "|---|---:|---:|---:|"]
    for name in sorted(before.keys() | after.keys()):
        old, new = before.get(name), after.get(name)
        delta = f"{rate(new) - rate(old):+.2f}" if old and new else ("追加" if new else "削除")
        lines.append(f"| {name or '**全体**'} | {cell(old)} | {cell(new)} | {delta} |")

    missing = []
    for line in functions:
        location, function, percent = line.split()
        if percent == "0.0%":
            missing.append(f"- `{location.removeprefix(MODULE).rstrip(':')}` `{function}`")
    lines += ["", "<details>", f"<summary>検証対象で実行率が 0.0% の関数（{len(missing)}件）</summary>",
              "", *missing, "", "</details>", "",
              "集計はこの OS での Go テストのみです。別プロセスの E2E、SQLite の試験、"
              "Lean の証明、変異の検出状況は別途確認してください。", ""]
    return "\n".join(lines)


def compare(ref):
    if not ref.strip():
        raise ValueError("a base commit is required")
    base = subprocess.check_output(["git", "rev-parse", "--verify", "--end-of-options",
                                    ref + "^{commit}"], cwd=ROOT, text=True).strip()
    platform = subprocess.check_output(["go", "version"], cwd=ROOT, env=GO_ENV, text=True).strip()
    with tempfile.TemporaryDirectory(prefix="leanrein-coverage-") as tmp:
        tmp = Path(tmp)
        archive = tmp / "base.tar"
        subprocess.run(["git", "archive", "--format=tar", "-o", archive, base], cwd=ROOT, check=True)
        with tarfile.open(archive) as tar:
            tar.extractall(tmp / "base", filter="data")
        before, _ = measure(tmp / "base", tmp / "base.out")
        after, functions = measure(ROOT, tmp / "current.out")
        return summary(base, before, after, functions, platform)


def publish(report):
    print(report)
    if path := os.getenv("GITHUB_STEP_SUMMARY"):
        with open(path, "a", encoding="utf-8") as stream:
            print(report, file=stream)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True, help="base commit to compare with this checkout")
    args = parser.parse_args()
    try:
        publish(compare(args.base))
    except (OSError, ValueError, subprocess.CalledProcessError, tarfile.TarError):
        publish("## Go の文カバレッジ\n\n計測に失敗したため、比較できません。実行ログを確認してください。")
        raise
