"""Join Lean's target interactions to the live OpenAPI surface and check the guide."""
import argparse
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from gen_core_api_reference import parse_openapi_yaml

DOC = ROOT / "doc/AgentHarness2026.md"
GEN = ROOT / "spec/.lake/build/bin/leanrein-gen"
BEGIN = "<!-- BEGIN generated ClientSurface -->"
END = "<!-- END generated ClientSurface -->"


def rows(flag):
    data = subprocess.check_output([GEN, flag], encoding="utf-8").splitlines()
    seen = set()
    for line in data:
        fields = line.split("\t")
        if len(fields) != 3 or not all(fields) or "|" in line or fields[0] in seen:
            raise SystemExit(f"{flag}: invalid or duplicate row {line!r}")
        seen.add(fields[0])
        yield fields
    if not seen:
        raise SystemExit(f"{flag}: empty table")


def render():
    version, operations = parse_openapi_yaml(ROOT / "api/openapi.v1.yaml")
    endpoints = {}
    for (method, path), metadata in operations.items():
        key = metadata["operation_id"]
        if not key or key in endpoints:
            raise SystemExit(f"missing or duplicate operationId: {key!r}")
        endpoints[key] = f"`{method} {path}`"
    lines = [BEGIN, "", f"### 操作と API の対応（OpenAPI {version}）", "",
             "| CLI 設計名 | GUI の操作 | 公開 API の基礎操作 |", "|---|---|---|"]
    for cli, gui, op in rows("--client-entries"):
        if op != "-" and op not in endpoints:
            raise SystemExit(f"{cli}: unknown OpenAPI operationId {op}")
        endpoint = endpoints.get(op, "専用 API 未提供")
        lines.append(f"| `{cli}` | {gui} | {endpoint} |")
    lines += ["", "### Run の状態と待機結果", "",
              "| GET で確認した状態 | 中止が成立または終端だった場合 | 待機の終了コード |", "|---|---|---|"]
    for state, cancel, code in rows("--client-states"):
        lines.append(f"| `{state}` | `{cancel}` | {code} |")
    return "\n".join([*lines, "", END])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    text = DOC.read_text(encoding="utf-8")
    if text.count(BEGIN) != 1 or text.count(END) != 1 or text.index(BEGIN) >= text.index(END):
        raise SystemExit("missing, duplicate or misplaced ClientSurface markers")
    expected = text.split(BEGIN)[0] + render() + text.split(END)[1]
    if args.write:
        DOC.write_text(expected, encoding="utf-8")
    elif expected != text:
        raise SystemExit("ClientSurface drift: review changes and run python3 ci/check_client_spec.py --write")
    print("ClientSurface: Lean vocabulary, Run FSM and OpenAPI checked against Markdown")


if __name__ == "__main__":
    main()
