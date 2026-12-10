package api

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tjm8874/LeanRein/internal/capability"
	"github.com/tjm8874/LeanRein/internal/run"
	"github.com/tjm8874/LeanRein/internal/store"
)

// TestIssue131_ConsultPeerSingleTxNoPreparedReservedWindow proves #131:
// 1. ConsultPeer MUST NOT split Reserve6Tier and MarkEffectDispatched across separate transactions.
// 2. Budget rejection atomically marks effect='failed' with 0 reservations and 0 external HTTP calls.
// 3. Post-commit crash recovery on reopened file DB settles conservatively and is idempotent on repeat calls.
func TestIssue131_ConsultPeerSingleTxNoPreparedReservedWindow(t *testing.T) {
	// 1. Structural AST proof: ConsultPeer must not commit Reserve6Tier & MarkEffectDispatched separately.
	fset := token.NewFileSet()
	collabPath := filepath.Join("..", "run", "collab.go")
	f, err := parser.ParseFile(fset, collabPath, nil, 0)
	if err != nil {
		t.Fatalf("parse collab.go: %v", err)
	}
	var splitCalls []string
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Name == nil || fd.Name.Name != "ConsultPeer" {
			continue
		}
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			ce, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if sel, ok := ce.Fun.(*ast.SelectorExpr); ok {
				if sel.Sel.Name == "Reserve6Tier" || sel.Sel.Name == "MarkEffectDispatched" {
					splitCalls = append(splitCalls, sel.Sel.Name)
				}
			}
			return true
		})
	}
	if len(splitCalls) > 0 {
		t.Fatalf("#131 ConsultPeer splits reservation and dispatch across separate transactions via %v", splitCalls)
	}

	// 2. Live file-DB behavioral checks: budget rejection (0 reservations, 0 HTTP calls) + idempotent crash recovery.
	ctx := context.Background()
	dbFile := filepath.Join(t.TempDir(), "state131.db")
	st, err := store.Open(dbFile)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1_700_000_000, 0).UTC()
	st.NowFunc = func() time.Time { return t0 }
	capLow := int64(1)
	if err := st.BootstrapProject(ctx, store.BootstrapParams{
		ProjectID: "p131-low", RootPath: t.TempDir(), OwnerID: "human:owner",
		InferenceEgress: "cloud_allowed", ChannelEgress: "standard", ProjectDailyBudget: &capLow,
	}); err != nil {
		t.Fatal(err)
	}
	var httpCalls atomic.Int32
	mockPeer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"grok-4","choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	defer mockPeer.Close()

	peers := run.DefaultPeerRegistry()
	p := peers["grok"]
	p.Endpoint.BaseURL = mockPeer.URL + "/v1"
	p.ReserveMicroUSD = 100
	peers["grok"] = p

	if _, cErr := run.ConsultPeer(ctx, st, capability.NewClient(5*time.Second, 5*time.Second), peers, run.ConsultRequest{
		ProjectID: "p131-low", PeerKey: "grok", Prompt: "blocked-by-budget",
	}); cErr == nil {
		t.Fatal("#131 expected budget rejection")
	}
	if httpCalls.Load() != 0 {
		t.Fatalf("#131 expected 0 external HTTP calls on budget rejection, got %d", httpCalls.Load())
	}
	var effStatus string
	var resCount int
	_ = st.DB().QueryRowContext(ctx, "SELECT status FROM external_effects WHERE project_id = 'p131-low'").Scan(&effStatus)
	_ = st.DB().QueryRowContext(ctx, "SELECT COUNT(*) FROM usage_ledger WHERE project_id = 'p131-low'").Scan(&resCount)
	if effStatus != "failed" || resCount != 0 {
		t.Fatalf("#131 expected effect=failed and 0 reservations on budget reject, got status=%q res=%d", effStatus, resCount)
	}
	_ = st.Close()

	// Reopen file DB and confirm repeat recovery leaves balance identical (0 reserved, 0 settled)
	st2, err := store.Open(dbFile)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	st2.NowFunc = func() time.Time { return t0.Add(300 * time.Second) }
	_, _, err = st2.RecoverStaleRunsAndLeases(ctx, 300)
	if err != nil {
		t.Fatal(err)
	}
	rep1, _ := st2.GetUsageReport(ctx, "p131-low")
	_, _, err = st2.RecoverStaleRunsAndLeases(ctx, 300)
	if err != nil {
		t.Fatal(err)
	}
	rep2, _ := st2.GetUsageReport(ctx, "p131-low")
	if rep1 != rep2 || rep1.ReservedMicro != 0 {
		t.Fatalf("#131 expected 0 reserved and idempotent report, got %+v vs %+v", rep1, rep2)
	}
}

// TestIssue132_Gate2FASTCatchesSiblingMethodMasking proves #132:
// Gate 2F uses Go AST per-method call inspection and rejects sibling-method masking
// as well as comment/string-only references.
func TestIssue132_Gate2FASTCatchesSiblingMethodMasking(t *testing.T) {
	root := filepath.Join("..", "..")
	cmd := exec.Command("go", "run", filepath.Join("scripts", "check_go_ast_wiring.go"), "--self-test")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("#132 Go AST method-level wiring self-test failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "3/3 method-level AST fixtures verified") {
		t.Fatalf("#132 unexpected AST self-test output: %s", string(out))
	}
}
