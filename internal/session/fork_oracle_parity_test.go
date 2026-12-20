package session

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tjm8874/LeanRein/internal/store"
)

type relForkOracleReq struct {
	Leaf     string  `json:"leaf"`
	Sessions [][]any `json:"sessions"`
	Events   [][]any `json:"events"`
}

func encodeRelForkJSON(t *testing.T, req relForkOracleReq) string {
	t.Helper()
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal relForkOracleReq: %v", err)
	}
	return string(b)
}

func rankOfTaint(tc string) string {
	switch tc {
	case "none":
		return "0"
	case "repo_pinned":
		return "1"
	default:
		return "2"
	}
}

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
	}
	var cases []testCase
	var batchLines []string
	for _, depth := range []int{0, 31, 32, 33} {
		for _, evID := range []int64{1, 2} {
			sess := [][]any{{"d0", nil, nil}}
			for step := 1; step <= depth; step++ {
				sess = append(sess, []any{fmt.Sprintf("d%d", step), fmt.Sprintf("d%d", step-1), 1})
			}
			leaf := fmt.Sprintf("d%d", depth)
			cases = append(cases, testCase{depth: depth, evID: evID, leaf: leaf})
			batchLines = append(batchLines, encodeRelForkJSON(t, relForkOracleReq{
				Leaf:     leaf,
				Sessions: sess,
				Events:   [][]any{{evID, "d0", "repo_pinned"}},
			}))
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
		gotRank := rankOfTaint(gotTaint)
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

// TestIssue140_ForkOraclePreservesSpecialCharSessionIDs verifies #140:
// Session IDs containing commas, colons, and pipes (`child,one`, `sub:a|b,c`) are
// preserved losslessly via JSON in `leanrein-oracle rel-fork-batch`, match Go's
// `MaxVisibleSessionTaint` (boundary event 1 -> rank 1, event 2 -> rank 0), and
// malformed input lines fail closed with non-zero exit.
func TestIssue140_ForkOraclePreservesSpecialCharSessionIDs(t *testing.T) {
	root := filepath.Join("..", "..")
	cliBytes, err := os.ReadFile(filepath.Join(root, "spec", "LeanRein", "OracleCli.lean"))
	if err != nil {
		t.Fatalf("read OracleCli.lean: %v", err)
	}
	if !strings.Contains(string(cliBytes), "Lean.Json.parse") {
		t.Fatalf("#140 OracleCli.lean rel-fork-batch must use reversible Lean.Json.parse decoding")
	}

	oracleBin := filepath.Join(root, "spec", ".lake", "build", "bin", "leanrein-oracle")
	if _, err := os.Stat(oracleBin); err != nil {
		t.Skipf("leanrein-oracle binary not built at %s; run `cd spec && lake build` first", oracleBin)
	}

	type spCase struct {
		childID string
		evID    int64
		want    string
	}
	cases := []spCase{
		{"child,one", 1, "1"},
		{"child,one", 2, "0"},
		{"sub:a|b,c", 1, "1"},
		{"sub:a|b,c", 2, "0"},
	}
	var batchLines []string
	for _, tc := range cases {
		batchLines = append(batchLines, encodeRelForkJSON(t, relForkOracleReq{
			Leaf:     tc.childID,
			Sessions: [][]any{{"s1", nil, nil}, {tc.childID, "s1", 1}},
			Events:   [][]any{{tc.evID, "s1", "repo_pinned"}},
		}))
	}

	cmd := exec.Command(oracleBin, "rel-fork-batch")
	cmd.Stdin = strings.NewReader(strings.Join(batchLines, "\n") + "\n")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("#140 leanrein-oracle rel-fork-batch failed: %v\nstderr=%s", err, stderr.String())
	}
	oracleOuts := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(oracleOuts) != len(cases) {
		t.Fatalf("#140 expected %d outputs, got %d", len(cases), len(oracleOuts))
	}

	ctx := context.Background()
	for i, tc := range cases {
		st, err := store.Open(":memory:")
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if err := st.BootstrapProject(ctx, store.BootstrapParams{
			ProjectID: "p140", ProjectName: "P140", RootPath: t.TempDir(),
			OwnerID: "human:owner", InferenceEgress: "loopback_only", ChannelEgress: "none",
		}); err != nil {
			st.Close()
			t.Fatalf("BootstrapProject: %v", err)
		}
		if _, err := st.DB().ExecContext(ctx,
			"INSERT INTO sessions(id, project_id, space_kind, owner_principal_id, profile_id, profile_version, title, created_at, updated_at) VALUES ('s1','p140','personal_dm','human:owner','default',1,'s1',1,1)",
		); err != nil {
			st.Close()
			t.Fatalf("insert s1: %v", err)
		}
		if _, err := st.DB().ExecContext(ctx,
			"INSERT INTO sessions(id, project_id, space_kind, owner_principal_id, profile_id, profile_version, parent_session_id, forked_at_event_id, title, created_at, updated_at) VALUES (?,'p140','personal_dm','human:owner','default',1,'s1',1,?,1,1)",
			tc.childID, tc.childID,
		); err != nil {
			st.Close()
			t.Fatalf("insert child %q: %v", tc.childID, err)
		}
		if _, err := st.DB().ExecContext(ctx,
			"INSERT INTO events(event_id, session_id, run_id, turn_seq, kind, taint_class, parts_json, text_content, created_at) VALUES (?,'s1',NULL,1,'user_msg','repo_pinned','[]','ev',1)",
			tc.evID,
		); err != nil {
			st.Close()
			t.Fatalf("insert event: %v", err)
		}

		gotRank := rankOfTaint(MaxVisibleSessionTaint(ctx, st, tc.childID))
		st.Close()
		leanRank := strings.TrimSpace(oracleOuts[i])
		if gotRank != tc.want || leanRank != tc.want {
			t.Fatalf("#140 child=%q ev=%d mismatch: prod=%s lean=%s want=%s", tc.childID, tc.evID, gotRank, leanRank, tc.want)
		}
	}

	// Malformed JSON line must fail closed with non-zero exit code.
	badCmd := exec.Command(oracleBin, "rel-fork-batch")
	badCmd.Stdin = strings.NewReader("child,one:s1:1|broken\n")
	if err := badCmd.Run(); err == nil {
		t.Fatalf("#140 expected malformed rel-fork-batch line to fail closed with non-zero exit")
	}
}

func TestForkOracleNullableBoundary226(t *testing.T) {
	const oracle = "../../spec/.lake/build/bin/leanrein-oracle"
	if _, err := os.Stat(oracle); os.IsNotExist(err) && os.Getenv("LEANREIN_REQUIRE_ORACLE") == "" {
		t.Skip("build Lean oracle for parity")
	}
	ctx := context.Background()
	for _, boundary := range []any{nil, 0, 1} {
		t.Run(fmt.Sprint(boundary), func(t *testing.T) {
			st, err := store.Open(":memory:")
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			must(st.BootstrapProject(ctx, store.BootstrapParams{ProjectID: "p"}))
			sessions := [][]any{{"sess-p", nil, nil}, {"child", "sess-p", boundary}, {"grand", "child", 2}}
			for _, s := range sessions[1:] {
				_, err := st.DB().Exec("INSERT INTO sessions(id,project_id,space_kind,owner_principal_id,profile_id,profile_version,parent_session_id,forked_at_event_id,title,created_at,updated_at) VALUES (?,'p','personal_dm','human:owner','default',1,?,?,'fork',1,1)", s...)
				must(err)
			}
			var events [][]any
			for i, ev := range [][]any{{1, "sess-p", "repo_pinned"}, {2, "child", "external"}} {
				_, err := st.DB().Exec("INSERT INTO events(event_id,session_id,turn_seq,kind,taint_class,parts_json,text_content,created_at) VALUES (?,?,1,'user_msg',?,'[]','ev',1)", ev...)
				must(err)
				events = append(events, ev)
				want := "0"
				if boundary == 1 {
					want = "1"
				}
				if i == 1 {
					want = "2"
				}
				for _, leaf := range []string{"child", "grand"} {
					cmd := exec.Command(oracle, "rel-fork-batch")
					cmd.Stdin = strings.NewReader(encodeRelForkJSON(t, relForkOracleReq{leaf, sessions, events}) + "\n")
					out, err := cmd.Output()
					must(err)
					got := rankOfTaint(MaxVisibleSessionTaint(ctx, st, leaf))
					if got != want || strings.TrimSpace(string(out)) != want {
						t.Errorf("leaf=%s childEvent=%v SQL=%s Lean=%q want=%s", leaf, i == 1, got, out, want)
					}
				}
			}
		})
	}
}

func TestForkParentIdentity231(t *testing.T) {
	const oracle = "../../spec/.lake/build/bin/leanrein-oracle"
	if _, err := os.Stat(oracle); os.IsNotExist(err) && os.Getenv("LEANREIN_REQUIRE_ORACLE") == "" {
		t.Skip("build Lean oracle for parity")
	}
	ctx := context.Background()
	for _, id := range []string{"p", "", "a,b"} {
		t.Run("parent="+id, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			st, err := store.Open(":memory:")
			must(err)
			defer st.Close()
			must(st.BootstrapProject(ctx, store.BootstrapParams{ProjectID: "p"}))
			runSQL := func(q string, args ...any) { t.Helper(); _, err := st.DB().Exec(q, args...); must(err) }
			runSQL("INSERT INTO sessions(id,project_id,owner_principal_id,parent_session_id,forked_at_event_id,title,created_at,updated_at) VALUES (?,'p','human:owner',NULL,NULL,'parent',1,1),('c','p','human:owner',?,1,'child',1,1)", id, id)
			runSQL("INSERT INTO events(event_id,session_id,turn_seq,kind,taint_class,parts_json,text_content,created_at) VALUES (1,?,1,'user_msg','external','[]','ev',1)", id)
			check := func(parent any, want string) {
				t.Helper()
				var stored any
				must(st.DB().QueryRow("SELECT parent_session_id FROM sessions WHERE id='c'").Scan(&stored))
				if stored != parent {
					t.Fatalf("parent=%#v want %#v", stored, parent)
				}
				req := relForkOracleReq{"c", [][]any{{"c", parent, 1}}, [][]any{}}
				if parent != nil {
					req.Sessions = append([][]any{{id, nil, nil}}, req.Sessions...)
					req.Events = [][]any{{1, id, "external"}}
				}
				cmd := exec.Command(oracle, "rel-fork-batch")
				cmd.Stdin = strings.NewReader(encodeRelForkJSON(t, req) + "\n")
				out, err := cmd.Output()
				must(err)
				if got := rankOfTaint(MaxVisibleSessionTaint(ctx, st, "c")); got != want || strings.TrimSpace(string(out)) != want {
					t.Fatalf("Go=%s Lean=%s want=%s", got, out, want)
				}
			}
			check(id, "2")
			runSQL("SAVEPOINT detach")
			runSQL("DELETE FROM sessions WHERE id=?", id)
			check(nil, "0")
			runSQL("ROLLBACK TO detach")
			check(id, "2")
			runSQL("RELEASE detach")
		})
	}
}
