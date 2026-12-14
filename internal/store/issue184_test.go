package store

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Execute Gate 2A's actual file scanner on a tiny module, including on the
// unpatched base. Only the Lean generator's list of verified files is a fixture.
func TestIssue184GoTestBudget(t *testing.T) {
	gate, err := os.ReadFile("../../scripts/check_go_gates.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, body, ok := strings.Cut(string(gate), "python3 - <<'PY'\n")
	scanner, _, end := strings.Cut(body, "\nPY\n")
	if !ok || !end {
		t.Fatal("Gate 2A scanner missing")
	}
	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	run := func() (string, error) {
		cmd := exec.Command("python3", "-B", "-c", scanner)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if err := os.Mkdir(filepath.Join(dir, "ci"), 0700); err != nil {
		t.Fatal(err)
	}
	write("ci/check_audit.py", "def verify_generated_go_files(root): return {'verified.go'}\n")
	write("go.mod", "module example.org/budget\n\ngo 1.27.5\n")
	lines := func(n int) string { return "package budget\n" + strings.Repeat("// line\n", n-1) }
	write("impl.go", lines(500))
	write("verified.go", lines(2500))
	for i := 0; i < 20; i++ {
		write(fmt.Sprintf("case%d_test.go", i), lines(500))
	}
	write("extra_test.go", lines(1))
	if out, err := run(); err != nil {
		if strings.Contains(out, "Test Go LOC 10001 exceeds 10,000 cap") {
			t.Fatal("ISSUE_184_TEST_LOC_CAP")
		}
		t.Fatalf("10,001 test lines rejected: %v\n%s", err, out)
	}
	write("extra_test.go", lines(501))
	if out, err := run(); err != nil || !strings.Contains(out, "WARNING: extra_test.go") ||
		!strings.Contains(out, "21 test Go files (10501 LOC)") {
		t.Fatalf("expected advisory and exact test count: %v\n%s", err, out)
	}
	write("impl.go", lines(501))
	if out, err := run(); err == nil || !strings.Contains(out, "impl.go exceeds 500-line") {
		t.Fatalf("handwritten limit lost: %v\n%s", err, out)
	}
	write("impl.go", lines(500))
	write("verified.go", lines(2501))
	if out, err := run(); err == nil || !strings.Contains(out, "verified.go exceeds 2500-line") {
		t.Fatalf("generated limit lost: %v\n%s", err, out)
	}
}
