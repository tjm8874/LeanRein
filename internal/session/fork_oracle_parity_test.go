package session

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tjm8874/LeanRein/internal/store"
)

// TestIssue137_DeepForkTaintMatchesLeanOracle verifies #137:
// Compares production `MaxVisibleSessionTaint` directly against `leanrein-oracle rel-fork-batch`
// across depths 0, 31, 32, and 33 (acyclic same-project chains) with root `repo_pinned` event
// at the exact fork boundary (event_id == forked_at_event_id) and just after (event_id == forked_at_event_id + 1).
func TestIssue137_DeepForkTaintMatchesLeanOracle(t *testing.T) {
	root := filepath.Join("..", "..")
	// 1. Verify ci/check_stateful_conformance.py no longer uses hardcoded CI-only `anc.d < 32`.
	pyBytes, err := os.ReadFile(filepath.Join(root, "ci", "check_stateful_conformance.py"))
	if err != nil {
		t.Fatalf("read check_stateful_conformance.py: %v", err)
	}
	if strings.Contains(string(pyBytes), "anc.d < 32") {
		t.Fatalf("#137 ci/check_stateful_conformance.py still contains CI-only 32-step cutoff `anc.d < 32`")
	}

	oracleBin := filepath.Join(root, "spec", ".lake", "build", "bin", "leanrein-oracle")
	if _, err := os.Stat(oracleBin); err != nil {
		t.Skipf("leanrein-oracle binary not built at %s; run `cd spec && lake build` first", oracleBin)
	}

	type testCase struct {
		depth int
		evID  int64
		leaf  string
		line  string
	}
	var cases []testCase
	var batchLines []string
	for _, depth := range []int{0, 31, 32, 33} {
		for _, evID := range []int64{1, 2} {
			var sParts []string
			sParts = append(sParts, "d0::")
			for step := 1; step <= depth; step++ {
				sParts = append(sParts, fmt.Sprintf("d%d:d%d:1", step, step-1))
			}
			leaf := fmt.Sprintf("d%d", depth)
			line := fmt.Sprintf("%s|%s|%d:d0:repo_pinned", leaf, strings.Join(sParts, ","), evID)
			cases = append(cases, testCase{depth: depth, evID: evID, leaf: leaf, line: line})
			batchLines = append(batchLines, line)
		}
	}

	cmd := exec.Command(oracleBin, "rel-fork-batch")
	cmd.Stdin = strings.NewReader(strings.Join(batchLines, "\n") + "\n")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("leanrein-oracle rel-fork-batch failed: %v\nstderr=%s", err, stderr.String())
	}
	oracleOuts := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(oracleOuts) != len(cases) {
		t.Fatalf("expected %d oracle outputs, got %d", len(cases), len(oracleOuts))
	}

	rankOf := func(tc string) string {
		switch tc {
		case "none":
			return "0"
		case "repo_pinned":
			return "1"
		default:
			return "2"
		}
	}

	ctx := context.Background()
	for i, tc := range cases {
		st, err := store.Open(":memory:")
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if err := st.BootstrapProject(ctx, store.BootstrapParams{
			ProjectID: "p137", ProjectName: "P137", RootPath: t.TempDir(),
			OwnerID: "human:owner", InferenceEgress: "loopback_only", ChannelEgress: "none",
		}); err != nil {
			st.Close()
			t.Fatalf("BootstrapProject: %v", err)
		}
		if _, err := st.DB().ExecContext(ctx,
			"INSERT INTO sessions(id, project_id, space_kind, owner_principal_id, profile_id, profile_version, title, created_at, updated_at) VALUES ('d0','p137','personal_dm','human:owner','default',1,'d0',1,1)",
		); err != nil {
			st.Close()
			t.Fatalf("insert root session: %v", err)
		}
		for step := 1; step <= tc.depth; step++ {
			if _, err := st.DB().ExecContext(ctx,
				"INSERT INTO sessions(id, project_id, space_kind, owner_principal_id, profile_id, profile_version, parent_session_id, forked_at_event_id, title, created_at, updated_at) VALUES (?,'p137','personal_dm','human:owner','default',1,?,1,?,1,1)",
				fmt.Sprintf("d%d", step), fmt.Sprintf("d%d", step-1), fmt.Sprintf("d%d", step),
			); err != nil {
				st.Close()
				t.Fatalf("insert fork d%d: %v", step, err)
			}
		}
		if _, err := st.DB().ExecContext(ctx,
			"INSERT INTO events(event_id, session_id, run_id, turn_seq, kind, taint_class, parts_json, text_content, created_at) VALUES (?,'d0',NULL,1,'user_msg','repo_pinned','[]','ev',1)",
			tc.evID,
		); err != nil {
			st.Close()
			t.Fatalf("insert root event: %v", err)
		}

		gotTaint := MaxVisibleSessionTaint(ctx, st, tc.leaf)
		st.Close()
		gotRank := rankOf(gotTaint)
		wantRank := strings.TrimSpace(oracleOuts[i])
		expectedRank := "1"
		if tc.depth > 0 && tc.evID > 1 {
			expectedRank = "0"
		}
		if gotRank != expectedRank || wantRank != expectedRank {
			t.Fatalf("#137 depth=%d ev_id=%d mismatch: prod MaxVisibleSessionTaint=%s (rank=%s), lean_oracle=%s, expected=%s",
				tc.depth, tc.evID, gotTaint, gotRank, wantRank, expectedRank)
		}
	}
}
