package store

import (
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/tjm8874/LeanRein/internal/policy"
)

func boundaryRows(t *testing.T, mode string, count int) []string {
	t.Helper()
	const bin = "../../spec/.lake/build/bin/leanrein-oracle"
	if _, err := os.Stat(bin); os.IsNotExist(err) && os.Getenv("LEANREIN_REQUIRE_ORACLE") != "1" {
		t.Skip("build Lean oracle for parity")
	}
	out, err := exec.Command(bin, mode).Output()
	rows := strings.Fields(string(out))
	if err != nil || len(rows) != count {
		t.Fatalf("%s: %d vectors, %v", mode, len(rows), err)
	}
	return rows
}

func TestSOP234(t *testing.T) {
	rows := boundaryRows(t, "sop-masks", 64)
	s := boundaryStore(t, ":memory:")
	mustExecBoundary(t, s.DB(), "INSERT INTO principals VALUES ('human:review','human','review',NULL,'loopback',1);INSERT INTO project_members(project_id,principal_id,role,joined_at) VALUES('default','human:review','reviewer',1)")
	recorded := 0
	for i, row := range rows {
		v := strings.Split(row, "|")
		if len(v) != 8 || v[7] != strconv.Itoa(i) {
			t.Fatal(row)
		}
		f := sopFacts{Member: v[0] == "true", Writer: v[1] == "true", Ordered: v[2] == "true", Writes: v[3] == "true", Bounded: v[4] == "true", Bound: v[5] == "true"}
		want := v[6] == "true"
		if sopMask(f) != i || (policy.MCPAdmission[i] == '1') != want {
			t.Fatal("SOP_MASK", row)
		}
		if f.Writer && !f.Member {
			continue
		}
		caller, run := "human:missing", "missing"
		if f.Writer {
			caller = "human:owner"
		} else if f.Member {
			caller = "human:review"
		}
		if f.Ordered {
			run = ""
		}
		got := s.AdmitTool(context.Background(), "default", caller, "consult_peer", run, f.Writes, f.Bounded, f.Bound)
		var mask int
		var status string
		err := s.DB().QueryRow("SELECT json_extract(sampling_json,'$.sop_mask'),status FROM run_spans WHERE kind='tool_call' ORDER BY rowid DESC LIMIT 1").Scan(&mask, &status)
		if err != nil || mask != i || got != want || (status == "admitted") != want {
			t.Fatalf("SOP_MASK %s: %d %s %v", row, mask, status, err)
		}
		recorded++
	}
	if recorded != 48 {
		t.Fatal(recorded)
	}
	t.Log("64 masks, 48 persisted spans")
}
