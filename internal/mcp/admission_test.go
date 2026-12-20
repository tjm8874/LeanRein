package mcp

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/tjm8874/LeanRein/internal/policy"
	"github.com/tjm8874/LeanRein/internal/store"
)

func TestSOP228(t *testing.T) {
	const bin = "../../spec/.lake/build/bin/leanrein-oracle"
	if _, err := os.Stat(bin); os.IsNotExist(err) && os.Getenv("LEANREIN_REQUIRE_ORACLE") == "" {
		t.Skip("build Lean oracle for parity")
	}
	var lines strings.Builder
	for i := 0; i < 64; i++ {
		fmt.Fprintln(&lines, i)
	}
	cmd := exec.Command(bin, "sop-batch")
	cmd.Stdin = strings.NewReader(lines.String())
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	results := strings.Fields(string(out))
	if len(results) != 64 || len(policy.MCPAdmission) != 64 {
		t.Fatal("incomplete SOP table")
	}
	accepted := 0
	for i, r := range results {
		if r != strconv.FormatBool(policy.MCPAdmission[i] == '1') {
			t.Fatalf("decision %d mismatch", i)
		}
		if r == "true" {
			accepted++
		}
	}
	if accepted != 3 {
		t.Fatalf("unexpected admission count %d", accepted)
	}
	t.Logf("SOP decisions: %d admitted, %d denied", accepted, 64-accepted)
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.WithValue(context.Background(), stdioPrincipal{}, "human:owner")
	if err := st.BootstrapProject(ctx, store.BootstrapParams{ProjectID: "p"}); err != nil {
		t.Fatal(err)
	}
	b := Broker{Store: st, ProjectID: "p"}
	if _, err := st.DB().Exec("INSERT INTO principals VALUES ('human:review','human','review',NULL,'loopback',1);INSERT INTO project_members(project_id,principal_id,role,joined_at) VALUES('p','human:review','reviewer',1)"); err != nil {
		t.Fatal(err)
	}
	invalid := policy.MCPMaxTokens + 1
	for range 2 {
		noRun, _, _ := b.handleConsultPeer(ctx, nil, ConsultPeerArgs{RunID: "missing", Prompt: "x", Peer: "local-qwen4"})
		excess, _, _ := b.handleConsultPeer(ctx, nil, ConsultPeerArgs{MaxTokens: &invalid, Prompt: "x", Peer: "local-qwen4"})
		escalation, _, _ := b.handleStartScheduledTask(context.WithValue(ctx, stdioPrincipal{}, "human:review"), nil, StartScheduledTaskArgs{AutomationID: "job", FireSlotKey: "now"})
		for _, res := range []bool{noRun.IsError, excess.IsError, escalation.IsError} {
			if !res {
				t.Fatal("SOP_BYPASS")
			}
		}
	}
	var blocked, effects int
	if err := st.DB().QueryRow("SELECT count(*),(SELECT count(*) FROM automation_fires)+(SELECT count(*) FROM external_effects) FROM run_spans WHERE kind='tool_call' AND status='denied'").Scan(&blocked, &effects); err != nil || blocked != 6 || effects != 0 {
		t.Fatalf("SOP_BYPASS: %d denied, %d effects: %v", blocked, effects, err)
	}
}

// Every production handler starts at admission. Only the scheduler handler
// can enter the transaction, including on an idempotent retry.
func TestSOPRoutes228(t *testing.T) {
	want := map[string]string{"handleConsultPeer": "consult_peer", "handleCrossFamilyReview": "run_cross_family_review", "handleListModelsAndQuota": "list_models_and_quota", "handleStartScheduledTask": "start_scheduled_task", "handleGetRunStatus": "get_run_status", "handleCollectRunResult": "collect_run_result"}
	seen := map[string]int{}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			name := fn.Name.Name
			if tool, ok := want[name]; ok {
				st, ok := fn.Body.List[0].(*ast.IfStmt)
				if !ok || st.Init == nil {
					t.Fatalf("SOP_ROUTE %s", name)
				}
				init := st.Init.(*ast.AssignStmt)
				call := init.Rhs[0].(*ast.CallExpr)
				test := st.Cond.(*ast.BinaryExpr)
				ret := st.Body.List[0].(*ast.ReturnStmt)
				if call.Fun.(*ast.SelectorExpr).Sel.Name != "admit" || call.Args[2].(*ast.BasicLit).Value != strconv.Quote(tool) || test.Op != token.NEQ || test.X.(*ast.Ident).Name != "denied" || test.Y.(*ast.Ident).Name != "nil" || ret.Results[0].(*ast.Ident).Name != "denied" {
					t.Fatalf("SOP_ROUTE %s", name)
				}
				seen[name]++
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if c, ok := n.(*ast.CallExpr); ok {
					if a, ok := c.Fun.(*ast.SelectorExpr); ok && a.Sel.Name == "AddTool" {
						handler := c.Args[2].(*ast.SelectorExpr).Sel.Name
						tool := c.Args[1].(*ast.UnaryExpr).X.(*ast.CompositeLit).Elts[0].(*ast.KeyValueExpr).Value.(*ast.BasicLit).Value
						if name != "NewServer" || want[handler] == "" || tool != strconv.Quote(want[handler]) {
							t.Fatal("SOP_ROUTE unmapped tool")
						}
						seen["registered"+handler]++
						return false
					}
				}
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				method := sel.Sel.Name
				if method == "AddTool" {
					t.Fatalf("SOP_ROUTE unexpected registration in %s", name)
				}
				if want[method] != "" || method == "startScheduledIdempotent" && name != "handleStartScheduledTask" || method == "ConsultPeer" && name != "handleConsultPeer" || method == "RunCrossFamilyReview" && name != "handleCrossFamilyReview" {
					t.Fatalf("SOP_ROUTE direct call %s in %s", method, name)
				}
				return true
			})
		}
	}
	for name := range want {
		if seen[name] != 1 || seen["registered"+name] != 1 {
			t.Fatalf("SOP_ROUTE %s (%d)", name, seen[name])
		}
	}
}
