//go:build ignore

// Gate 2F Go AST Method-Level SSOT Callsite Verifier (#132, #131).
//
// Parses target Go files with `go/parser` and verifies per-(file, method) AST
// call expressions (`*ast.CallExpr`), immune to comments, string literals, and
// sibling-method masking inside the same file.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
)

type Rule struct {
	File           string `json:"file"`
	Method         string `json:"method"`
	RequiredCall   string `json:"required_call,omitempty"`   // e.g. "policy.CanFinalizeEffect" or "*.PrepareReserveAndDispatchPeerAtomic"
	ForbiddenCall  string `json:"forbidden_call,omitempty"`  // e.g. "*.Reserve6Tier"
	Reason         string `json:"reason"`
}

func selectorCallMatches(ce *ast.CallExpr, pattern string) bool {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	parts := strings.SplitN(pattern, ".", 2)
	if len(parts) != 2 {
		return sel.Sel.Name == pattern
	}
	wantRecv, wantFn := parts[0], parts[1]
	if sel.Sel.Name != wantFn {
		return false
	}
	if wantRecv == "*" {
		return true
	}
	if id, ok := sel.X.(*ast.Ident); ok {
		return id.Name == wantRecv
	}
	return false
}

func verifyRule(src any, r Rule) error {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, r.File, src, 0)
	if err != nil {
		return fmt.Errorf("%s: parse error: %w", r.File, err)
	}
	var target *ast.FuncDecl
	for _, decl := range f.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if ok && fd.Name != nil && fd.Name.Name == r.Method {
			target = fd
			break
		}
	}
	if target == nil || target.Body == nil {
		return fmt.Errorf("%s::%s: method not found in AST", r.File, r.Method)
	}
	foundReq := false
	foundForbid := false
	ast.Inspect(target.Body, func(n ast.Node) bool {
		ce, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if r.RequiredCall != "" && selectorCallMatches(ce, r.RequiredCall) {
			foundReq = true
		}
		if r.ForbiddenCall != "" && selectorCallMatches(ce, r.ForbiddenCall) {
			foundForbid = true
		}
		return true
	})
	if r.RequiredCall != "" && !foundReq {
		return fmt.Errorf("%s::%s missing required AST call %q (%s)", r.File, r.Method, r.RequiredCall, r.Reason)
	}
	if r.ForbiddenCall != "" && foundForbid {
		return fmt.Errorf("%s::%s contains forbidden AST call %q (%s)", r.File, r.Method, r.ForbiddenCall, r.Reason)
	}
	return nil
}

func runSelfTests() error {
	// Fixture 1 (#132): CompleteEffect calls policy.CanFinalizeEffect, FinalizePeerDispatchAtomic does NOT -> MUST FAIL naming FinalizePeerDispatchAtomic.
	fixSiblingOnly := `package store
func (s *Store) CompleteEffect() { policy.CanFinalizeEffect("a", "b") }
func (s *Store) FinalizePeerDispatchAtomic() { _ = "no guard here" }
`
	if err := verifyRule(fixSiblingOnly, Rule{
		File: "fixture1.go", Method: "FinalizePeerDispatchAtomic", RequiredCall: "policy.CanFinalizeEffect", Reason: "fixture",
	}); err == nil || !strings.Contains(err.Error(), "FinalizePeerDispatchAtomic") {
		return fmt.Errorf("self-test 1 failed: expected missing FinalizePeerDispatchAtomic error, got %v", err)
	}

	// Fixture 2 (#132): Reference only in comment or string literal -> MUST FAIL.
	fixCommentAndString := `package store
func (s *Store) FinalizePeerDispatchAtomic() {
	// policy.CanFinalizeEffect("a", "b")
	_ = "policy.CanFinalizeEffect(a, b)"
}
`
	if err := verifyRule(fixCommentAndString, Rule{
		File: "fixture2.go", Method: "FinalizePeerDispatchAtomic", RequiredCall: "policy.CanFinalizeEffect", Reason: "fixture",
	}); err == nil {
		return fmt.Errorf("self-test 2 failed: comment/string reference unexpectedly passed AST check")
	}

	// Fixture 3 (#132): Both methods have real AST calls -> MUST PASS.
	fixBoth := `package store
func (s *Store) CompleteEffect() { policy.CanFinalizeEffect("a", "b") }
func (s *Store) FinalizePeerDispatchAtomic() { policy.CanFinalizeEffect("a", "b") }
`
	for _, m := range []string{"CompleteEffect", "FinalizePeerDispatchAtomic"} {
		if err := verifyRule(fixBoth, Rule{
			File: "fixture3.go", Method: m, RequiredCall: "policy.CanFinalizeEffect", Reason: "fixture",
		}); err != nil {
			return fmt.Errorf("self-test 3 failed on %s: %v", m, err)
		}
	}
	return nil
}

func main() {
	rulesJSON := flag.String("rules-json", "", "JSON array of AST wiring rules")
	selfTest := flag.Bool("self-test", false, "Run built-in #132 fixture self-tests")
	flag.Parse()

	if *selfTest {
		if err := runSelfTests(); err != nil {
			fmt.Fprintf(os.Stderr, "[Gate 2F AST Self-Test] FAIL: %v\n", err)
			os.Exit(1)
		}
	}
	if *rulesJSON == "" {
		if *selfTest {
			fmt.Println("[Gate 2F AST Self-Test] OK: 3/3 method-level AST fixtures verified.")
		}
		return
	}
	var rules []Rule
	if err := json.Unmarshal([]byte(*rulesJSON), &rules); err != nil {
		fmt.Fprintf(os.Stderr, "invalid rules JSON: %v\n", err)
		os.Exit(2)
	}
	var errs []string
	for _, r := range rules {
		if err := verifyRule(nil, r); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintf(os.Stderr, "[Gate 2F AST Wiring] FAIL: %s\n", e)
		}
		os.Exit(1)
	}
	fmt.Printf("[Gate 2F AST Wiring] OK: %d/%d method-level Go AST wiring rules verified (0 sibling/comment/string bypasses).\n", len(rules), len(rules))
}
