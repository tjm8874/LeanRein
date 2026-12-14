package store

import (
	"os/exec"
	"testing"
)

// The audit and coverage gates must agree on the emitted suffix of the real schema.
func TestIssue178SQLCoverageBoundary(t *testing.T) {
	const probe = `from pathlib import Path
from check_audit import count_human_sql_lines
from measure_lean_coverage import _sql_generated_line_set
src = Path("../db/schema.sql").read_text()
lines = src.splitlines()
if _sql_generated_line_set(lines) != set(range(count_human_sql_lines(src)+1, len(lines)+1)):
    raise SystemExit("ISSUE_178_WRONG_SQL_BOUNDARY")
`
	cmd := exec.Command("python3", "-B", "-c", probe)
	cmd.Dir = "../../ci"
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("coverage probe: %v\n%s", err, out)
	}
}
