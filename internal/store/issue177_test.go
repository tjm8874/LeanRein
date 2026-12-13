package store

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestIssue177_EnvCheckScansImportedModuleData is the Real Red->Green regression test for #177.
// Compiles cleanly on base commit c87f974f and fails with ISSUE_177_ENV_CHECK_MISSED_IMPORTED_VACUOUS_THEOREM.
func TestIssue177_EnvCheckScansImportedModuleData(t *testing.T) {
	script, err := filepath.Abs(filepath.Join("..", "..", "ci", "check_lean_spec_faithfulness.py"))
	if err != nil {
		t.Fatal(err)
	}
	type probeResp struct {
		Status   string `json:"status"`
		EnvCheck struct {
			Status          string `json:"status"`
			ModulesChecked  int    `json:"modules_checked"`
			TheoremsChecked int    `json:"theorems_checked"`
			EnvVacuous      []struct {
				Theorem string `json:"theorem"`
				Detail  string `json:"detail"`
			} `json:"env_vacuous"`
		} `json:"env_check"`
	}
	runProbe := func(leanSrc string) (int, probeResp) {
		t.Helper()
		dir := t.TempDir()
		_ = os.WriteFile(filepath.Join(dir, "lean-toolchain"), []byte("leanprover/lean4:v4.36.0\n"), 0o600)
		_ = os.WriteFile(filepath.Join(dir, "lakefile.toml"), []byte("name = \"probe\"\n[[lean_lib]]\nname = \"Probe\"\n"), 0o600)
		_ = os.WriteFile(filepath.Join(dir, "Probe.lean"), []byte(leanSrc+"\n"), 0o600)
		bCmd := exec.Command("lake", "build", "Probe")
		bCmd.Dir = dir
		if out, bErr := bCmd.CombinedOutput(); bErr != nil {
			t.Fatalf("lake build Probe failed: %v\n%s", bErr, string(out))
		}
		out, cErr := exec.Command("python3", "-B", script, dir, "--env-check", "--json").CombinedOutput()
		rc := 0
		if cErr != nil {
			if ee, ok := cErr.(*exec.ExitError); ok {
				rc = ee.ExitCode()
			} else {
				t.Fatalf("exec check_lean_spec_faithfulness.py: %v", cErr)
			}
		}
		var parsed probeResp
		if uErr := json.Unmarshal(out, &parsed); uErr != nil {
			t.Fatalf("parse json output: %v\nraw=%s", uErr, string(out))
		}
		return rc, parsed
	}

	// 1. Imported `False -> True` MUST fail with direct_False_binder and theorems_checked >= 1
	rcVac, resVac := runProbe("theorem vac : False → True := fun _ => trivial")
	foundVac := false
	for _, v := range resVac.EnvCheck.EnvVacuous {
		if v.Theorem == "vac" && v.Detail == "direct_False_binder" {
			foundVac = true
		}
	}
	if rcVac == 0 || resVac.EnvCheck.Status != "FAIL" || resVac.EnvCheck.TheoremsChecked < 1 || !foundVac {
		t.Fatalf("ISSUE_177_ENV_CHECK_MISSED_IMPORTED_VACUOUS_THEOREM: rc=%d env=%+v", rcVac, resVac.EnvCheck)
	}

	// 2. Control `True -> True` MUST pass with theorems_checked == 1 and 0 env_vacuous
	rcCtl, resCtl := runProbe("theorem vac : True → True := fun h => h")
	if rcCtl != 0 || resCtl.EnvCheck.Status != "PASS" || resCtl.EnvCheck.TheoremsChecked != 1 || len(resCtl.EnvCheck.EnvVacuous) != 0 {
		t.Fatalf("ISSUE_177_CONTROL_FAILED: rc=%d env=%+v", rcCtl, resCtl.EnvCheck)
	}

	// 3. Missing terminal marker or missing module count record MUST fail closed
	pyCheck := `import sys, pathlib; sys.path.insert(0, sys.argv[1]); import check_lean_spec_faithfulness as m
for bad in ("ENV_JUNK_MODULE:1:1:Probe\n", "ENV_JUNK_SCAN_DONE\n"):
    try:
        m._scan_counts(bad, ["Probe"], pathlib.Path("."))
        raise SystemExit("expected ValueError for " + repr(bad))
    except ValueError:
        pass
`
	if out, pErr := exec.Command("python3", "-B", "-c", pyCheck, filepath.Dir(script)).CombinedOutput(); pErr != nil {
		t.Fatalf("ISSUE_177_SCAN_COUNTS_GUARD_FAILED: %v\n%s", pErr, string(out))
	}
}
