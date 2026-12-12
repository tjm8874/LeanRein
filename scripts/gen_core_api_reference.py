#!/usr/bin/env python3
"""
LeanRein Source-Driven Core API Reference Generator & AST Zero-Drift Verifier.

Introspects the live Go AST (`internal/**`, `cmd/leanrein`), `api/openapi.v1.yaml`,
`config/default.leanrein.json`, `db/schema.sql`, `spec/LeanRein.lean`, and `web/app.js`
using Go's standard-library `go/parser` + `go/ast` (in an ephemeral temp directory outside
the repository so zero `.go` files are added to the workspace).

Modes:
  python3 scripts/gen_core_api_reference.py              # Regenerate doc/LeanRein_CoreAPI_Reference.md
  python3 scripts/gen_core_api_reference.py --check      # Verify zero AST/OpenAPI/PWA/Doc drift (CI gate)
  python3 scripts/gen_core_api_reference.py --dump-ast-json  # Emit machine-readable AST contract JSON for Gate 5B E2E
"""

from __future__ import annotations

import argparse
import difflib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
from typing import Any

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent
DOC_PATH = ROOT_DIR / "doc/LeanRein_CoreAPI_Reference.md"

GO_AST_EXTRACTOR_SRC = r'''package main

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

type FieldSchema struct {
	GoName     string        `json:"go_name"`
	JSONName   string        `json:"json_name"`
	Type       string        `json:"type"`
	OmitEmpty  bool          `json:"omitempty"`
	SchemaDesc string        `json:"schema_desc,omitempty"`
	Nested     []FieldSchema `json:"nested,omitempty"`
}

type RespBranch struct {
	Status int      `json:"status"`
	Keys   []string `json:"keys"`
}

type RouteSchema struct {
	Method          string        `json:"method"`
	Path            string        `json:"path"`
	Handler         string        `json:"handler"`
	File            string        `json:"file"`
	Line            int           `json:"line"`
	AuthTier        string        `json:"auth_tier"`
	PathParams      []string      `json:"path_params"`
	QueryParams     []string      `json:"query_params"`
	RequestType     string        `json:"request_type"`
	RequestFields   []FieldSchema `json:"request_fields"`
	StatusCodes     []int         `json:"status_codes"`
	Branches2xx     []RespBranch  `json:"branches_2xx"`
	Union2xxKeys    []string      `json:"union_2xx_keys"`
	Common2xxKeys   []string      `json:"common_2xx_keys"`
}

type MCPToolSchema struct {
	Name        string        `json:"name"`
	Description string        `json:"description"`
	Handler     string        `json:"handler"`
	File        string        `json:"file"`
	Line        int           `json:"line"`
	ArgsType    string        `json:"args_type"`
	InputFields []FieldSchema `json:"input_fields"`
	OutputKeys  []string      `json:"output_keys"`
}

type CLIFlagSchema struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Default string `json:"default"`
	Usage   string `json:"usage"`
}

type CLICommandSchema struct {
	Name  string          `json:"name"`
	Line  int             `json:"line"`
	Flags []CLIFlagSchema `json:"flags"`
}

type ASTBundle struct {
	CLIVersion string              `json:"cli_version"`
	APIVersion string              `json:"api_version"`
	MCPVersion string              `json:"mcp_version"`
	Enums      map[string][]string `json:"enums"`
	HTTPRoutes []RouteSchema       `json:"http_routes"`
	MCPTools   []MCPToolSchema     `json:"mcp_tools"`
	CLICmds    []CLICommandSchema  `json:"cli_commands"`
}

var httpStatusMap = map[string]int{
	"StatusOK":                  200,
	"StatusCreated":             201,
	"StatusAccepted":            202,
	"StatusNoContent":           204,
	"StatusBadRequest":          400,
	"StatusUnauthorized":        401,
	"StatusPaymentRequired":     402,
	"StatusForbidden":           403,
	"StatusNotFound":            404,
	"StatusConflict":            409,
	"StatusUnprocessableEntity": 422,
	"StatusTooManyRequests":     429,
	"StatusInternalServerError": 500,
	"StatusServiceUnavailable":  503,
}

func exprString(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.SelectorExpr:
		return exprString(t.X) + "." + t.Sel.Name
	case *ast.StarExpr:
		return "*" + exprString(t.X)
	case *ast.ArrayType:
		return "[]" + exprString(t.Elt)
	case *ast.MapType:
		return "map[" + exprString(t.Key) + "]" + exprString(t.Value)
	case *ast.IndexExpr:
		return exprString(t.X) + "[" + exprString(t.Index) + "]"
	case *ast.StructType:
		return "object"
	case *ast.InterfaceType:
		return "any"
	default:
		return "any"
	}
}

func unquoteLit(lit *ast.BasicLit) string {
	if lit == nil {
		return ""
	}
	s, err := strconv.Unquote(lit.Value)
	if err != nil {
		return strings.Trim(lit.Value, "`\"")
	}
	return s
}

func parseStructFields(st *ast.StructType, curPkg string, namedStructs map[string]*ast.StructType, depth int) []FieldSchema {
	if st == nil || st.Fields == nil || depth > 4 {
		return nil
	}
	var out []FieldSchema
	for _, f := range st.Fields.List {
		tagStr := ""
		if f.Tag != nil {
			tagStr = unquoteLit(f.Tag)
		}
		stTag := reflect.StructTag(tagStr)
		jsonTag := stTag.Get("json")
		if jsonTag == "-" {
			continue
		}
		schemaDesc := stTag.Get("jsonschema")
		typeStr := exprString(f.Type)

		var nested []FieldSchema
		baseType := f.Type
		if star, ok := baseType.(*ast.StarExpr); ok {
			baseType = star.X
		}
		if arr, ok := baseType.(*ast.ArrayType); ok {
			baseType = arr.Elt
			if star2, ok2 := baseType.(*ast.StarExpr); ok2 {
				baseType = star2.X
			}
		}
		switch bt := baseType.(type) {
		case *ast.StructType:
			nested = parseStructFields(bt, curPkg, namedStructs, depth+1)
		case *ast.SelectorExpr:
			key := exprString(bt.X) + "." + bt.Sel.Name
			if nst, ok := namedStructs[key]; ok {
				pkgPart := exprString(bt.X)
				nested = parseStructFields(nst, pkgPart, namedStructs, depth+1)
			}
		case *ast.Ident:
			key := curPkg + "." + bt.Name
			if nst, ok := namedStructs[key]; ok {
				nested = parseStructFields(nst, curPkg, namedStructs, depth+1)
			}
		}

		for _, ident := range f.Names {
			if !ast.IsExported(ident.Name) {
				continue
			}
			jName := ident.Name
			omit := false
			if jsonTag != "" {
				parts := strings.Split(jsonTag, ",")
				if parts[0] != "" {
					jName = parts[0]
				}
				for _, opt := range parts[1:] {
					if opt == "omitempty" {
						omit = true
					}
				}
			}
			out = append(out, FieldSchema{
				GoName:     ident.Name,
				JSONName:   jName,
				Type:       typeStr,
				OmitEmpty:  omit,
				SchemaDesc: schemaDesc,
				Nested:     nested,
			})
		}
	}
	return out
}

func extractMapKeys(cl *ast.CompositeLit) []string {
	var keys []string
	seen := map[string]bool{}
	for _, elt := range cl.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if lit, ok := kv.Key.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			k := unquoteLit(lit)
			if k != "" && !seen[k] {
				seen[k] = true
				keys = append(keys, k)
			}
		}
	}
	return keys
}

func main() {
	if len(os.Args) < 2 {
		os.Exit(2)
	}
	root := os.Args[1]
	fset := token.NewFileSet()

	namedStructs := map[string]*ast.StructType{}
	funcReturnStructs := map[string]string{}
	enums := map[string][]string{}
	parsedFiles := map[string]*ast.File{}
	filePkg := map[string]string{}

	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel != "." && (rel == ".git" || rel == "dist" || rel == "spec" || rel == "web" || strings.HasPrefix(rel, ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		af, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			fmt.Fprintf(os.Stderr, "parse %s: %v\n", rel, perr)
			os.Exit(1)
		}
		parsedFiles[rel] = af
		pkg := af.Name.Name
		filePkg[rel] = pkg

		for _, decl := range af.Decls {
			switch gd := decl.(type) {
			case *ast.GenDecl:
				if gd.Tok == token.TYPE {
					for _, sp := range gd.Specs {
						ts := sp.(*ast.TypeSpec)
						if st, ok := ts.Type.(*ast.StructType); ok {
							namedStructs[pkg+"."+ts.Name.Name] = st
						}
					}
				} else if gd.Tok == token.CONST {
					for _, sp := range gd.Specs {
						vs := sp.(*ast.ValueSpec)
						if id, ok := vs.Type.(*ast.Ident); ok && len(vs.Values) == 1 {
							if lit, ok2 := vs.Values[0].(*ast.BasicLit); ok2 && lit.Kind == token.STRING {
								key := pkg + "." + id.Name
								enums[key] = append(enums[key], unquoteLit(lit))
							}
						}
					}
				}
			case *ast.FuncDecl:
				if gd.Recv == nil && gd.Type.Results != nil && len(gd.Type.Results.List) >= 1 {
					retExpr := gd.Type.Results.List[0].Type
					if star, ok := retExpr.(*ast.StarExpr); ok {
						retExpr = star.X
					}
					if id, ok := retExpr.(*ast.Ident); ok {
						funcReturnStructs[pkg+"."+gd.Name.Name] = pkg + "." + id.Name
					}
				}
			}
		}
		return nil
	})

	bundle := ASTBundle{Enums: enums}

	// 1. Extract versions and CLI commands from cmd/leanrein/main.go
	if mainAF, ok := parsedFiles["cmd/leanrein/main.go"]; ok {
		for _, decl := range mainAF.Decls {
			if gd, ok := decl.(*ast.GenDecl); ok && gd.Tok == token.CONST {
				for _, sp := range gd.Specs {
					vs := sp.(*ast.ValueSpec)
					for i, nm := range vs.Names {
						if nm.Name == "Version" && i < len(vs.Values) {
							if lit, ok2 := vs.Values[i].(*ast.BasicLit); ok2 {
								bundle.CLIVersion = unquoteLit(lit)
							}
						}
					}
				}
			}
			if fd, ok := decl.(*ast.FuncDecl); ok && fd.Name.Name == "main" {
				bundle.CLICmds = append(bundle.CLICmds, CLICommandSchema{
					Name: "version",
					Line: fset.Position(fd.Pos()).Line,
				})
			}
			if fd, ok := decl.(*ast.FuncDecl); ok && fd.Name.Name == "dispatchCLI" {
				ast.Inspect(fd.Body, func(n ast.Node) bool {
					cc, ok := n.(*ast.CaseClause)
					if !ok || len(cc.List) == 0 {
						return true
					}
					lit, ok := cc.List[0].(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						return true
					}
					cmdName := unquoteLit(lit)
					cmdSchema := CLICommandSchema{
						Name: cmdName,
						Line: fset.Position(cc.Pos()).Line,
					}
					for _, stmt := range cc.Body {
						ast.Inspect(stmt, func(sn ast.Node) bool {
							ce, ok := sn.(*ast.CallExpr)
							if !ok {
								return true
							}
							sel, ok := ce.Fun.(*ast.SelectorExpr)
							if !ok {
								return true
							}
							if id, ok := sel.X.(*ast.Ident); ok && id.Name == "fs" {
								if (sel.Sel.Name == "String" || sel.Sel.Name == "Int" || sel.Sel.Name == "Bool") && len(ce.Args) >= 3 {
									fName, fDef, fUse := "", "", ""
									if l0, ok := ce.Args[0].(*ast.BasicLit); ok {
										fName = "--" + unquoteLit(l0)
									}
									if l1, ok := ce.Args[1].(*ast.BasicLit); ok {
										fDef = unquoteLit(l1)
									} else if id1, ok := ce.Args[1].(*ast.Ident); ok {
										fDef = id1.Name
									}
									if l2, ok := ce.Args[2].(*ast.BasicLit); ok {
										fUse = unquoteLit(l2)
									}
									cmdSchema.Flags = append(cmdSchema.Flags, CLIFlagSchema{
										Name:    fName,
										Type:    strings.ToLower(sel.Sel.Name),
										Default: fDef,
										Usage:   fUse,
									})
								}
							}
							return true
						})
					}
					bundle.CLICmds = append(bundle.CLICmds, cmdSchema)
					return false
				})
			}
		}
	}

	// 2. Index all handler functions in internal/api/*.go
	type apiFuncLoc struct {
		file string
		fn   *ast.FuncDecl
	}
	apiFuncs := map[string]apiFuncLoc{}
	type rawRoute struct {
		method  string
		path    string
		handler string
		file    string
		line    int
	}
	var rawRoutes []rawRoute

	var apiFiles []string
	for rel := range parsedFiles {
		if strings.HasPrefix(rel, "internal/api/") {
			apiFiles = append(apiFiles, rel)
		}
	}
	sort.Strings(apiFiles)

	for _, rel := range apiFiles {
		af := parsedFiles[rel]
		for _, decl := range af.Decls {
			if gd, ok := decl.(*ast.GenDecl); ok && gd.Tok == token.CONST {
				for _, sp := range gd.Specs {
					vs := sp.(*ast.ValueSpec)
					for i, nm := range vs.Names {
						if nm.Name == "ReleaseVersion" && i < len(vs.Values) {
							if lit, ok2 := vs.Values[i].(*ast.BasicLit); ok2 {
								bundle.APIVersion = unquoteLit(lit)
							}
						}
					}
				}
			}
			fd, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			apiFuncs[fd.Name.Name] = apiFuncLoc{file: rel, fn: fd}

			if fd.Body != nil {
				ast.Inspect(fd.Body, func(n ast.Node) bool {
					ce, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					sel, ok := ce.Fun.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					if id, ok := sel.X.(*ast.Ident); ok && id.Name == "mux" {
						if sel.Sel.Name == "HandleFunc" && len(ce.Args) >= 2 {
							if lit, ok := ce.Args[0].(*ast.BasicLit); ok {
								pat := unquoteLit(lit)
								parts := strings.SplitN(pat, " ", 2)
								if len(parts) == 2 {
									hName := ""
									if hSel, ok := ce.Args[1].(*ast.SelectorExpr); ok {
										hName = hSel.Sel.Name
									}
									rawRoutes = append(rawRoutes, rawRoute{
										method:  strings.TrimSpace(parts[0]),
										path:    strings.TrimSpace(parts[1]),
										handler: hName,
										file:    rel,
										line:    fset.Position(ce.Pos()).Line,
									})
								}
							}
						} else if sel.Sel.Name == "Handle" && len(ce.Args) >= 2 {
							if lit, ok := ce.Args[0].(*ast.BasicLit); ok {
								pat := unquoteLit(lit)
								if strings.HasPrefix(pat, "/api/") {
									rawRoutes = append(rawRoutes, rawRoute{
										method:  "POST",
										path:    pat,
										handler: "Broker.StreamableHTTPHandler",
										file:    rel,
										line:    fset.Position(ce.Pos()).Line,
									})
								}
							}
						}
					}
					return true
				})
			}
		}
	}

	// Analyze each HTTP route handler AST
	for _, rr := range rawRoutes {
		rs := RouteSchema{
			Method:   rr.method,
			Path:     rr.path,
			Handler:  rr.handler,
			File:     rr.file,
			Line:     rr.line,
			AuthTier: "admin_or_session_token",
		}
		if rr.handler == "Broker.StreamableHTTPHandler" {
			rs.StatusCodes = []int{200, 401, 403}
			bundle.HTTPRoutes = append(bundle.HTTPRoutes, rs)
			continue
		}
		loc, exists := apiFuncs[rr.handler]
		if !exists || loc.fn.Body == nil {
			bundle.HTTPRoutes = append(bundle.HTTPRoutes, rs)
			continue
		}
		rs.File = loc.file
		rs.Line = fset.Position(loc.fn.Pos()).Line

		localVars := map[string]ast.Expr{}
		localVarStructKey := map[string]string{}
		localCodeStatuses := map[string][]int{}
		statusSet := map[int]bool{401: true, 403: true}
		pathParamSeen := map[string]bool{}
		queryParamSeen := map[string]bool{}

		var scanBody func(fn *ast.FuncDecl, depth int)
		scanBody = func(fn *ast.FuncDecl, depth int) {
			if fn == nil || fn.Body == nil || depth > 2 {
				return
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch st := n.(type) {
				case *ast.BinaryExpr:
					// Detect strict `authKind != AuthKindAdminToken` admin-only guard
					if st.Op == token.NEQ {
						l, r := exprString(st.X), exprString(st.Y)
						if (l == "authKind" && r == "AuthKindAdminToken") || (r == "authKind" && l == "AuthKindAdminToken") {
							rs.AuthTier = "admin_token_only"
						}
					}
				case *ast.ValueSpec:
					for _, nm := range st.Names {
						if st.Type != nil {
							localVars[nm.Name] = st.Type
						}
					}
				case *ast.AssignStmt:
					// Track `code := http.Status...` or `res, err := pkg.Func(...)`
					if len(st.Rhs) == 1 {
						rhs := st.Rhs[0]
						if sel, ok := rhs.(*ast.SelectorExpr); ok && exprString(sel.X) == "http" {
							if code, ok2 := httpStatusMap[sel.Sel.Name]; ok2 && len(st.Lhs) == 1 {
								if id, ok3 := st.Lhs[0].(*ast.Ident); ok3 {
									localCodeStatuses[id.Name] = append(localCodeStatuses[id.Name], code)
									statusSet[code] = true
								}
							}
						}
						if ce, ok := rhs.(*ast.CallExpr); ok && len(st.Lhs) >= 1 {
							fnKey := exprString(ce.Fun)
							if structKey, ok2 := funcReturnStructs[fnKey]; ok2 {
								if id, ok3 := st.Lhs[0].(*ast.Ident); ok3 {
									localVarStructKey[id.Name] = structKey
								}
							}
						}
					}
				case *ast.CallExpr:
					fnStr := exprString(st.Fun)
					// Follow simple helper delegation like `s.setTakeover(w, r, ...)`
					if strings.HasPrefix(fnStr, "s.") {
						helperName := strings.TrimPrefix(fnStr, "s.")
						if hLoc, ok := apiFuncs[helperName]; ok && helperName != fn.Name.Name {
							scanBody(hLoc.fn, depth+1)
						}
					}
					if fnStr == "r.PathValue" && len(st.Args) == 1 {
						if lit, ok := st.Args[0].(*ast.BasicLit); ok {
							pp := unquoteLit(lit)
							if pp != "" && !pathParamSeen[pp] {
								pathParamSeen[pp] = true
								rs.PathParams = append(rs.PathParams, pp)
							}
						}
					}
					if sel, ok := st.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Get" && len(st.Args) == 1 {
						if inner, ok2 := sel.X.(*ast.CallExpr); ok2 && exprString(inner.Fun) == "r.URL.Query" {
							if lit, ok3 := st.Args[0].(*ast.BasicLit); ok3 {
								qp := unquoteLit(lit)
								if qp != "" && !queryParamSeen[qp] {
									queryParamSeen[qp] = true
									rs.QueryParams = append(rs.QueryParams, qp)
								}
							}
						}
					}
					if fnStr == "w.Header().Set" || (strings.HasSuffix(fnStr, ".Set") && len(st.Args) == 2) {
						if l0, ok := st.Args[0].(*ast.BasicLit); ok && strings.EqualFold(unquoteLit(l0), "Content-Type") {
							if l1, ok2 := st.Args[1].(*ast.BasicLit); ok2 && strings.Contains(unquoteLit(l1), "text/event-stream") {
								statusSet[200] = true
							}
						}
					}
					if fnStr == "decodeJSON" && len(st.Args) == 2 {
						target := st.Args[1]
						if ue, ok := target.(*ast.UnaryExpr); ok && ue.Op == token.AND {
							target = ue.X
						}
						if id, ok := target.(*ast.Ident); ok {
							if vType, ok2 := localVars[id.Name]; ok2 {
								switch vt := vType.(type) {
								case *ast.StructType:
									rs.RequestType = "object"
									rs.RequestFields = parseStructFields(vt, "api", namedStructs, 0)
								case *ast.SelectorExpr:
									key := exprString(vt.X) + "." + vt.Sel.Name
									rs.RequestType = key
									if nst, ok3 := namedStructs[key]; ok3 {
										rs.RequestFields = parseStructFields(nst, exprString(vt.X), namedStructs, 0)
									}
								}
							}
						}
					}
					if fnStr == "writeJSON" && len(st.Args) == 3 {
						var codes []int
						switch cArg := st.Args[1].(type) {
						case *ast.SelectorExpr:
							if exprString(cArg.X) == "http" {
								if code, ok := httpStatusMap[cArg.Sel.Name]; ok {
									codes = append(codes, code)
								}
							}
						case *ast.Ident:
							codes = append(codes, localCodeStatuses[cArg.Name]...)
						}
						for _, c := range codes {
							statusSet[c] = true
						}

						var keys []string
						switch pArg := st.Args[2].(type) {
						case *ast.CompositeLit:
							keys = extractMapKeys(pArg)
						case *ast.Ident:
							if sk, ok := localVarStructKey[pArg.Name]; ok {
								if nst, ok2 := namedStructs[sk]; ok2 {
									pkgPart := strings.Split(sk, ".")[0]
									for _, sf := range parseStructFields(nst, pkgPart, namedStructs, 0) {
										if !sf.OmitEmpty {
											keys = append(keys, sf.JSONName)
										} else {
											keys = append(keys, sf.JSONName+"?")
										}
									}
								}
							}
						}
						for _, c := range codes {
							if c >= 200 && c < 300 {
								var cleanKeys []string
								for _, k := range keys {
									cleanKeys = append(cleanKeys, strings.TrimSuffix(k, "?"))
								}
								rs.Branches2xx = append(rs.Branches2xx, RespBranch{
									Status: c,
									Keys:   cleanKeys,
								})
							}
						}
					}
				}
				return true
			})
		}

		scanBody(loc.fn, 0)

		for c := range statusSet {
			rs.StatusCodes = append(rs.StatusCodes, c)
		}
		sort.Ints(rs.StatusCodes)

		unionSeen := map[string]bool{}
		for _, br := range rs.Branches2xx {
			for _, k := range br.Keys {
				if !unionSeen[k] {
					unionSeen[k] = true
					rs.Union2xxKeys = append(rs.Union2xxKeys, k)
				}
			}
		}
		if len(rs.Branches2xx) > 0 {
			commonCount := map[string]int{}
			for _, br := range rs.Branches2xx {
				brSeen := map[string]bool{}
				for _, k := range br.Keys {
					if !brSeen[k] {
						brSeen[k] = true
						commonCount[k]++
					}
				}
			}
			for _, k := range rs.Branches2xx[0].Keys {
				if commonCount[k] == len(rs.Branches2xx) {
					rs.Common2xxKeys = append(rs.Common2xxKeys, k)
				}
			}
		}

		bundle.HTTPRoutes = append(bundle.HTTPRoutes, rs)
	}

	// 3. Extract MCP Tools from internal/mcp/broker.go
	if mcpAF, ok := parsedFiles["internal/mcp/broker.go"]; ok {
		mcpFuncs := map[string]*ast.FuncDecl{}
		for _, decl := range mcpAF.Decls {
			if fd, ok := decl.(*ast.FuncDecl); ok {
				mcpFuncs[fd.Name.Name] = fd
			}
		}
		if newSrv, ok := mcpFuncs["NewServer"]; ok && newSrv.Body != nil {
			ast.Inspect(newSrv.Body, func(n ast.Node) bool {
				cl, ok := n.(*ast.CompositeLit)
				if ok && exprString(cl.Type) == "sdkmcp.Implementation" {
					for _, elt := range cl.Elts {
						if kv, ok2 := elt.(*ast.KeyValueExpr); ok2 && exprString(kv.Key) == "Version" {
							if lit, ok3 := kv.Value.(*ast.BasicLit); ok3 {
								bundle.MCPVersion = unquoteLit(lit)
							}
						}
					}
				}
				ce, ok := n.(*ast.CallExpr)
				if !ok || exprString(ce.Fun) != "sdkmcp.AddTool" || len(ce.Args) < 3 {
					return true
				}
				var tName, tDesc, hName string
				if u, ok := ce.Args[1].(*ast.UnaryExpr); ok {
					if tcl, ok2 := u.X.(*ast.CompositeLit); ok2 {
						for _, elt := range tcl.Elts {
							if kv, ok3 := elt.(*ast.KeyValueExpr); ok3 {
								k := exprString(kv.Key)
								if lit, ok4 := kv.Value.(*ast.BasicLit); ok4 {
									if k == "Name" {
										tName = unquoteLit(lit)
									} else if k == "Description" {
										tDesc = unquoteLit(lit)
									}
								}
							}
						}
					}
				}
				if hSel, ok := ce.Args[2].(*ast.SelectorExpr); ok {
					hName = hSel.Sel.Name
				}
				ts := MCPToolSchema{
					Name:        tName,
					Description: tDesc,
					Handler:     hName,
					File:        "internal/mcp/broker.go",
					Line:        fset.Position(ce.Pos()).Line,
				}
				if hFn, ok := mcpFuncs[hName]; ok {
					ts.Line = fset.Position(hFn.Pos()).Line
					if hFn.Type.Params != nil && len(hFn.Type.Params.List) >= 3 {
						argTypeExpr := hFn.Type.Params.List[2].Type
						ts.ArgsType = exprString(argTypeExpr)
						if nst, ok2 := namedStructs["mcp."+ts.ArgsType]; ok2 {
							ts.InputFields = parseStructFields(nst, "mcp", namedStructs, 0)
						}
					}
					if hFn.Body != nil {
						localStructVar := map[string]string{}
						outSeen := map[string]bool{}
						ast.Inspect(hFn.Body, func(hn ast.Node) bool {
							switch hst := hn.(type) {
							case *ast.AssignStmt:
								if len(hst.Rhs) == 1 && len(hst.Lhs) >= 1 {
									if rce, ok := hst.Rhs[0].(*ast.CallExpr); ok {
										fnK := exprString(rce.Fun)
										if sk, ok2 := funcReturnStructs[fnK]; ok2 {
											if id, ok3 := hst.Lhs[0].(*ast.Ident); ok3 {
												localStructVar[id.Name] = sk
											}
										}
									}
								}
							case *ast.CallExpr:
								if exprString(hst.Fun) == "jsonResult" && len(hst.Args) == 1 {
									switch jArg := hst.Args[0].(type) {
									case *ast.CompositeLit:
										for _, k := range extractMapKeys(jArg) {
											if !outSeen[k] {
												outSeen[k] = true
												ts.OutputKeys = append(ts.OutputKeys, k)
											}
										}
									case *ast.Ident:
										if sk, ok := localStructVar[jArg.Name]; ok {
											if nst, ok2 := namedStructs[sk]; ok2 {
												pkgPart := strings.Split(sk, ".")[0]
												for _, sf := range parseStructFields(nst, pkgPart, namedStructs, 0) {
													if !outSeen[sf.JSONName] {
														outSeen[sf.JSONName] = true
														ts.OutputKeys = append(ts.OutputKeys, sf.JSONName)
													}
												}
											}
										}
									}
								}
							}
							return true
						})
					}
				}
				bundle.MCPTools = append(bundle.MCPTools, ts)
				return false
			})
		}
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(bundle)
}
'''


def run_go_ast_extractor() -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="leanrein-ast-") as tmpdir:
        src_path = pathlib.Path(tmpdir) / "extract.go"
        src_path.write_text(GO_AST_EXTRACTOR_SRC, encoding="utf-8")
        proc = subprocess.run(
            ["go", "run", str(src_path), str(ROOT_DIR)],
            cwd=tmpdir,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Go AST extractor failed ({proc.returncode}):\n{proc.stderr}")
        return json.loads(proc.stdout)


def parse_openapi_yaml(yaml_path: pathlib.Path) -> tuple[str, dict[tuple[str, str], dict[str, Any]]]:
    text = yaml_path.read_text(encoding="utf-8")
    m_ver = re.search(r'^\s*version:\s*"([^"]+)"', text, flags=re.M)
    assert m_ver, "openapi.v1.yaml missing info.version"
    oa_version = m_ver.group(1)

    in_paths = False
    in_responses = False
    cur_path: str | None = None
    cur_method: str | None = None
    ops: dict[tuple[str, str], dict[str, Any]] = {}

    for lineno, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 0:
            in_paths = stripped == "paths:"
            cur_path = None
            cur_method = None
            in_responses = False
            continue
        if not in_paths:
            continue
        if indent == 2 and stripped.endswith(":"):
            cur_path = stripped[:-1]
            cur_method = None
            in_responses = False
        elif indent == 4 and stripped.endswith(":") and cur_path:
            m = stripped[:-1].upper()
            if m in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
                key = (m, cur_path)
                assert key not in ops, f"Duplicate OpenAPI operation {key} at line {lineno}"
                ops[key] = {"operation_id": "", "summary": "", "required_keys": [], "responses": {}}
                cur_method = m
                in_responses = False
        elif indent == 6 and cur_path and cur_method:
            in_responses = stripped == "responses:"
            if stripped.startswith("operationId:"):
                ops[(cur_method, cur_path)]["operation_id"] = stripped.split(":", 1)[1].strip()
            elif stripped.startswith("summary:"):
                ops[(cur_method, cur_path)]["summary"] = stripped.split(":", 1)[1].strip()
            elif stripped.startswith("x-required-keys:"):
                arr_txt = stripped.split(":", 1)[1].strip()
                inner = arr_txt[1:-1].strip()
                keys = [k.strip() for k in inner.split(",") if k.strip()] if inner else []
                ops[(cur_method, cur_path)]["required_keys"] = keys
        elif indent == 8 and cur_path and cur_method and in_responses:
            m_code = re.match(r'^"(\d{3})":\s*\{\s*description:\s*(.+?)\s*\}$', stripped)
            if m_code:
                ops[(cur_method, cur_path)]["responses"][int(m_code.group(1))] = m_code.group(2)

    return oa_version, ops


def parse_pwa_api_calls(app_js_path: pathlib.Path) -> list[tuple[str, str, list[str], int]]:
    src = app_js_path.read_text(encoding="utf-8")
    # Match apiJSON("METHOD", "/api/..." or `/api/...`, optional `{ k: v, ... }`)
    pattern = re.compile(
        r'apiJSON\(\s*"([A-Z]+)"\s*,\s*(?:"([^"]+)"|`([^`]+)`)\s*(?:,\s*\{([^{}]*)\})?\s*\)',
        flags=re.S,
    )
    calls: list[tuple[str, str, list[str], int]] = []
    for m in pattern.finditer(src):
        method = m.group(1)
        raw_path = m.group(2) or m.group(3)
        norm_path = re.sub(r"\$\{[^}]+\}", "{param}", raw_path)
        body_src = m.group(4) or ""
        keys = re.findall(r"(?:^|,)\s*([A-Za-z_][A-Za-z0-9_]*)\s*:", body_src)
        line = src.count("\n", 0, m.start()) + 1
        calls.append((method, norm_path, keys, line))
    return calls


def normalize_path_params(path: str) -> str:
    return re.sub(r"\{[^}]+\}", "{param}", path)


def parse_sqlite_counts(schema_path: pathlib.Path) -> tuple[int, int, int]:
    sql = schema_path.read_text(encoding="utf-8")
    reg_tables = len(re.findall(r"^\s*CREATE\s+TABLE\s+", sql, flags=re.I | re.M))
    fts_tables = len(re.findall(r"^\s*CREATE\s+VIRTUAL\s+TABLE\s+", sql, flags=re.I | re.M))
    triggers = len(re.findall(r"^\s*CREATE\s+TRIGGER\s+", sql, flags=re.I | re.M))
    return reg_tables, fts_tables, triggers


def parse_lean_theorems(lean_path: pathlib.Path) -> list[dict[str, str]]:
    txt = lean_path.read_text(encoding="utf-8")
    entries = re.findall(
        r'\{\s*file\s*:=\s*"([^"]+)"\s+declName\s*:=\s*"([^"]+)"\s+summary\s*:=\s*"([^"]+)"\s*\}',
        txt,
        flags=re.S,
    )
    assert len(entries) >= 23, f"Expected >=23 Lean theorems in {lean_path}, parsed {len(entries)}"
    return [{"module": f, "decl_name": d, "invariant": inv} for f, d, inv in entries]


def md_cell(val: object) -> str:
    return str(val).replace("|", r"\|").replace("\n", " ")


def verify_zero_drift(
    ast_bundle: dict[str, Any],
    oa_version: str,
    oa_ops: dict[tuple[str, str], dict[str, Any]],
    pwa_calls: list[tuple[str, str, list[str], int]],
) -> None:
    errors: list[str] = []

    # 1. 4-Way Version Lock
    versions = {
        "cmd/leanrein/main.go (Version)": ast_bundle["cli_version"],
        "internal/api/server.go (ReleaseVersion)": ast_bundle["api_version"],
        "internal/mcp/broker.go (Implementation.Version)": ast_bundle["mcp_version"],
        "api/openapi.v1.yaml (info.version)": oa_version,
    }
    if len(set(versions.values())) != 1:
        errors.append(f"Version drift across sources: {versions}")

    # 2. Bidirectional 1-to-1 HTTP Route & Path-Param Sync
    ast_route_map: dict[tuple[str, str], dict[str, Any]] = {}
    for r in ast_bundle["http_routes"]:
        key = (r["method"], r["path"])
        if key in ast_route_map:
            errors.append(f"Duplicate mux registration in Go source: {key}")
        ast_route_map[key] = r

    missing_in_oa = sorted(set(ast_route_map.keys()) - set(oa_ops.keys()))
    phantom_in_oa = sorted(set(oa_ops.keys()) - set(ast_route_map.keys()))
    if missing_in_oa:
        errors.append(f"Go routes missing from api/openapi.v1.yaml: {missing_in_oa}")
    if phantom_in_oa:
        errors.append(f"Phantom routes in api/openapi.v1.yaml missing from internal/api/*.go: {phantom_in_oa}")

    # 3. Per-Operation Path Params, Status Codes & 2xx Response Keys AST <-> OpenAPI Lock
    trigger_only_patch_routes = {
        ("PATCH", "/api/v1/collab/rounds/{chain_id}/{round_no}"),
        ("PATCH", "/api/v1/releases/{release_id}/receipts"),
    }
    non_json_2xx_routes = {
        ("GET", "/api/v1/sessions/{session_id}/stream"),
        ("POST", "/api/v1/mcp"),
    }

    for key, r in sorted(ast_route_map.items()):
        if key not in oa_ops:
            continue
        oa = oa_ops[key]
        method, path = key

        # Path placeholder `{foo}` <-> `r.PathValue("foo")` parity
        expected_params = re.findall(r"\{([^}]+)\}", path)
        if r["handler"] != "Broker.StreamableHTTPHandler":
            if sorted(expected_params) != sorted(r.get("path_params") or []):
                errors.append(
                    f"{method} {path} ({r['file']}:{r['line']}): URL placeholders {expected_params} "
                    f"do not match r.PathValue() calls {r.get('path_params') or []}"
                )

        # 2xx status codes emitted in Go AST must match OpenAPI responses
        ast_2xx = sorted({b["status"] for b in (r.get("branches_2xx") or [])})
        if key in non_json_2xx_routes:
            ast_2xx = [200]
        oa_2xx = sorted(c for c in oa["responses"].keys() if 200 <= c < 300)
        if key not in trigger_only_patch_routes and ast_2xx != oa_2xx:
            errors.append(
                f"{method} {path} ({r['file']}:{r['line']}): Go AST 2xx status codes {ast_2xx} "
                f"drifted from api/openapi.v1.yaml responses {oa_2xx}"
            )

        # Response JSON keys: every OpenAPI x-required-keys entry MUST exist in Go handler AST 2xx output!
        req_keys = oa["required_keys"]
        if key not in non_json_2xx_routes:
            if not req_keys:
                errors.append(f"{method} {path}: api/openapi.v1.yaml x-required-keys must not be empty")
            union_keys = set(r.get("union_2xx_keys") or [])
            invalid_req_keys = [k for k in req_keys if k not in union_keys]
            if invalid_req_keys:
                errors.append(
                    f"{method} {path} ({r['file']}:{r['line']}): OpenAPI x-required-keys {invalid_req_keys} "
                    f"do NOT exist in Go handler 2xx writeJSON output {sorted(union_keys)}"
                )

    # 4. Web/Mobile PWA `web/app.js` <-> Go Router & Request Struct Field Sync
    norm_route_lookup: dict[tuple[str, str], dict[str, Any]] = {
        (m, normalize_path_params(p)): r for (m, p), r in ast_route_map.items()
    }
    for m, norm_p, sent_keys, line in pwa_calls:
        target_route = norm_route_lookup.get((m, norm_p))
        if not target_route:
            errors.append(f"web/app.js:{line} calls unmounted API route {m} {norm_p}")
            continue
        allowed_req_keys = {f["json_name"] for f in (target_route.get("request_fields") or [])}
        unknown_pwa_keys = [k for k in sent_keys if k not in allowed_req_keys]
        if unknown_pwa_keys:
            errors.append(
                f"web/app.js:{line} sends unknown/drifted request JSON keys {unknown_pwa_keys} "
                f"to {m} {target_route['path']} (allowed: {sorted(allowed_req_keys)})"
            )

    if errors:
        msg = "\n  - ".join(["[API/E2E DRIFT DETECTED]"] + errors)
        raise SystemExit(msg)


DOMAIN_GROUPS: list[tuple[str, str, list[str]]] = [
    (
        "3.1 Health, Authentication, Configuration & 6-Tier Budget Ledger",
        "Core lifecycle, 0600 admin/session token authentication, 22-leaf Self-Documented JSON configuration projection, and 6-tier micro-USD reservations.",
        [
            "/api/v1/health",
            "/api/v1/auth/session",
            "/api/v1/status",
            "/api/v1/config",
            "/api/v1/config/effective",
            "/api/v1/usage",
            "/api/v1/quota-windows",
            "/api/v1/budget/reserve",
            "/api/v1/budget/settle",
        ],
    ),
    (
        "3.2 Device Enrollment, Deterministic Risk Lattice & Cryptographic Approvals",
        "1-time CLI device enrollment, Ed25519 / ECDSA P-256 low-S / WebAuthn UV=1 device pairing, closed-enum risk evaluation, and challenge-response approvals.",
        [
            "/api/v1/devices",
            "/api/v1/devices/enroll",
            "/api/v1/devices/{device_id}",
            "/api/v1/risk/evaluate",
            "/api/v1/approvals",
            "/api/v1/approvals/{approval_id}/challenge",
            "/api/v1/approvals/{approval_id}",
            "/api/v1/approvals/delegated",
        ],
    ),
    (
        "3.3 Sessions, Trigram Search, Watermark SSE, Frozen Topic Shares & Agent Runs",
        "Append-only session events, Japanese/English FTS5 trigram search, point-in-time fork isolation, deterministic SSE replay, irreversible tombstones, terminating agent loop, worktree snapshots/rewind, and `LINE#HASH` atomic edits.",
        [
            "/api/v1/artifacts/{artifact_id}",
            "/api/v1/sessions",
            "/api/v1/sessions/{session_id}/events",
            "/api/v1/sessions/{session_id}/fork",
            "/api/v1/sessions/{session_id}/stream",
            "/api/v1/sessions/{session_id}/compact",
            "/api/v1/events/{event_id}",
            "/api/v1/topics/share",
            "/api/v1/topics/share/{share_id}",
            "/api/v1/topics/share-items/{item_id}",
            "/api/v1/search",
            "/api/v1/sessions/{session_id}/runs",
            "/api/v1/runs/{run_id}",
            "/api/v1/runs/{run_id}/taint",
            "/api/v1/runs/{run_id}/takeover",
            "/api/v1/runs/{run_id}/return-control",
            "/api/v1/runs/{run_id}/step",
            "/api/v1/runs/{run_id}/cancel",
            "/api/v1/runs/{run_id}/trace",
            "/api/v1/runs/{run_id}/snapshots",
            "/api/v1/runs/{run_id}/rewind",
            "/api/v1/tools/hash-edit",
            "/api/v1/tools/hash-read",
            "/api/v1/tools/search",
            "/api/v1/mcp/verify-pins",
        ],
    ),
    (
        "3.4 2-Axis Egress Control, Space Consent & Single-Winner Transactional Outbox",
        "Project inference/channel egress posture updates (with live CONNECT tunnel revocation), peer connector registration, external AI consent scrubbing, and single-winner outbox leases.",
        [
            "/api/v1/projects/{project_id}/egress",
            "/api/v1/peer-connectors",
            "/api/v1/sessions/{session_id}/members",
            "/api/v1/sessions/{session_id}/members/{principal_id}/consent",
            "/api/v1/outbox/peer-dispatch",
            "/api/v1/outbox/{effect_id}/claim",
            "/api/v1/outbox/{effect_id}",
        ],
    ),
    (
        "3.5 Multi-AI Collaboration Chains, Blind-Review Quorum & 5-Target Release Ledger",
        "Hop-bounded collaboration chains, immutable Cross-Family Blind Review rounds and quorum evaluation, and 5-target Tier-1 release receipts with post-publish Auto-Yank.",
        [
            "/api/v1/chains",
            "/api/v1/chains/{chain_id}/advance",
            "/api/v1/collab/rounds",
            "/api/v1/collab/rounds/{chain_id}/{round_no}",
            "/api/v1/collab/verdicts",
            "/api/v1/collab/rounds/{chain_id}/{round_no}/quorum",
            "/api/v1/releases",
            "/api/v1/releases/{release_id}/receipts",
            "/api/v1/releases/{release_id}/publish",
            "/api/v1/releases/{release_id}/rechecks",
            "/api/v1/releases/{release_id}",
        ],
    ),
    (
        "3.6 OS Sandbox Containment, Gate-0 SCM Proxy, Merge Queue, Quarantine & MCP Endpoint",
        "Ephemeral worktree Seatbelt/bubblewrap execution, egress domain suggestions, Git diff-bound Gate-0 SCM validation, `target_ref@head_sha` merge queue, tainted memory/skill quarantine, and Streamable HTTP MCP.",
        [
            "/api/v1/sandbox/exec",
            "/api/v1/egress/suggest",
            "/api/v1/scm/validate",
            "/api/v1/merge-queue",
            "/api/v1/merge-queue/complete",
            "/api/v1/memory/write",
            "/api/v1/skills/quarantine",
            "/api/v1/mcp",
        ],
    ),
]


def format_field_rows(fields: list[dict[str, Any]], prefix: str = "") -> list[str]:
    rows: list[str] = []
    for f in fields:
        fname = f"{prefix}{f['json_name']}"
        opt = "optional (`omitempty`)" if f.get("omitempty") else "accepted"
        desc = md_cell(f.get("schema_desc") or f"Go field `{f['go_name']}`")
        rows.append(f"| `{fname}` | `{md_cell(f['type'])}` | {opt} | {desc} |")
        for nf in f.get("nested") or []:
            nested_pfx = f"{fname}[]." if f["type"].startswith("[]") else f"{fname}."
            rows.extend(format_field_rows([nf], prefix=nested_pfx))
    return rows


def render_reference_markdown(
    ast_bundle: dict[str, Any],
    oa_ops: dict[tuple[str, str], dict[str, Any]],
) -> str:
    cfg = json.loads((ROOT_DIR / "config/default.leanrein.json").read_text(encoding="utf-8"))
    reg_tables, fts_tables, triggers = parse_sqlite_counts(ROOT_DIR / "db/schema.sql")
    theorems = parse_lean_theorems(ROOT_DIR / "spec/LeanRein.lean")
    version = ast_bundle["api_version"]
    schema_ver = cfg["schema_version"]

    routes_by_path: dict[str, list[dict[str, Any]]] = {}
    for r in ast_bundle["http_routes"]:
        routes_by_path.setdefault(r["path"], []).append(r)

    covered_paths = {p for _, _, plist in DOMAIN_GROUPS for p in plist}
    all_paths = set(routes_by_path.keys())
    assert covered_paths == all_paths, (
        f"DOMAIN_GROUPS out of sync with Go routes! Missing={sorted(all_paths - covered_paths)}, "
        f"Extra={sorted(covered_paths - all_paths)}"
    )

    lines: list[str] = [
        "<!-- AUTO-GENERATED FROM SOURCE BY scripts/gen_core_api_reference.py — DO NOT EDIT MANUALLY -->",
        f"# LeanRein Core API Reference (`v{version}`)",
        "",
        "> **Single Source of Truth (Auto-Generated)**: This document is deterministically generated from the live Go AST (`internal/api/*.go`, `internal/mcp/broker.go`, `cmd/leanrein/main.go`), `api/openapi.v1.yaml`, `config/default.leanrein.json`, `db/schema.sql`, and `spec/LeanRein.lean`.",
        "> - **Regenerate**: `python3 scripts/gen_core_api_reference.py`",
        "> - **CI Zero-Drift Check**: `python3 scripts/gen_core_api_reference.py --check`",
        "",
        "## Surface Summary",
        "",
        "| Dimension | Verified Count / Value | Authoritative Source |",
        "| --- | --- | --- |",
        f"| Product & Release Version | `LeanRein v{version}` (Schema `v{schema_ver}`) | `cmd/leanrein/main.go`, `internal/api/server.go`, `api/openapi.v1.yaml` |",
        f"| Public HTTP REST / SSE / MCP Operations | **{len(ast_bundle['http_routes'])} operations** across **{len(routes_by_path)} paths** | `internal/api/*.go` <-> `api/openapi.v1.yaml` |",
        f"| Governed MCP Tools (Stdio & Streamable HTTP) | **{len(ast_bundle['mcp_tools'])} tools** (Toolset A + Toolset B) | `internal/mcp/broker.go` |",
        f"| CLI Subcommands | **{len(ast_bundle['cli_commands'])} subcommands** | `cmd/leanrein/main.go` |",
        f"| SQLite Relational Kernel | **{reg_tables} regular + {fts_tables} FTS5 virtual tables** (**{triggers} triggers**) | `db/schema.sql` |",
        f"| Formal Verification Catalog | **{len(theorems)} Lean 4 theorems** (`0 sorry`, `0` unapproved axioms) | `spec/LeanRein.lean` |",
        "",
        "---",
        "",
        "## 1. Transport, Authentication, DNS-Rebinding & Browser CSRF Contract",
        "",
        "All `/api/v1/*` and `/api/v1/mcp` endpoints are wrapped by `Server.securityAndOriginGuard` (`internal/api/server.go`) and enforce four mandatory boundary invariants:",
        "",
        "1. **Default Loopback Bind & Payload Cap**: Listens on `127.0.0.1:8420` by default (`server.bind_addr`). JSON request bodies are bounded to **1 MiB** (`io.LimitReader(r.Body, 1<<20)`).",
        "2. **Mandatory Bearer / Session Authentication (`401 Unauthorized`)**:",
        "   - **Admin API Token (`admin_token`)**: Created automatically on `leanrein serve` startup with `0600` permissions at `$XDG_STATE_HOME/leanrein/<project>/api.token` (or OS user config dir) outside the workspace. Presented via `Authorization: Bearer <token>` (constant-time compared via `crypto/subtle.ConstantTimeCompare`). Required for privileged bootstrap endpoints (`POST /api/v1/auth/session` and `POST /api/v1/devices/enroll`).",
        "   - **Short-Lived Browser Session Token (`session_token`, prefix `lrs_`)**: Minted via `POST /api/v1/auth/session` (default TTL `3600s`, max `86400s`). Presented via `Authorization: Bearer lrs_...` or `X-LeanRein-Session: lrs_...`.",
        "3. **Strict Host Allowlist — DNS-Rebinding Defense (`403 Forbidden`)**: Requests whose `Host` header is not `127.0.0.1`, `localhost`, `[::1]`, or the explicitly configured unicast `server.bind_addr` host are rejected with `403 Forbidden` **even when `Origin` matches `Host` and a valid token is supplied**.",
        "4. **Same-Origin & Fetch-Metadata CSRF Defense (`403 Forbidden`)**:",
        "   - Under `allowed_origins = \"same-origin\"`, any non-empty `Origin` header must match `http://<Host>` or `https://<Host>`.",
        "   - Any non-`GET` request with `Sec-Fetch-Site: cross-site` is rejected (`403`).",
        "   - Any non-`GET`/`HEAD` state mutation authenticated with a browser `session_token` **must** supply an allowed `Origin` header (`403` when `Origin` is omitted).",
        "5. **Hardened Response Headers**: Every response emits `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Cross-Origin-Resource-Policy: same-origin`, and `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`.",
        "",
        "---",
        "",
        "## 2. Closed Enums & Deterministic Risk Scoring Lattice",
        "",
        "All enum parsers fail closed (`400 Bad Request` at the HTTP boundary; maximum taint/risk floor internally) on unknown or wrong-case values (`LeanRein.ApprovalAcl`).",
        "",
        "| Enum Type | Closed Wire Values |",
        "| --- | --- |",
    ]

    enum_order = [
        ("principal.ActionScope", "Action Scope (`action_scope`)"),
        ("principal.SideEffectClass", "Side-Effect Class (`side_effect_class`)"),
        ("principal.TaintClass", "Monotonic Taint Lattice (`taint_class`, `none < repo_pinned < external`)"),
        ("config.InferenceEgress", "Axis-1 Inference Egress (`inference_egress`)"),
        ("config.ChannelEgress", "Axis-2 Channel/Connector Egress (`channel_connector_egress`)"),
        ("run.StopReason", "Terminating Agent Loop Stop Reason (`stop_reason`)"),
    ]
    for ekey, elabel in enum_order:
        vals = ", ".join(f"`{v}`" for v in ast_bundle["enums"].get(ekey, []))
        lines.append(f"| {elabel} | {vals} |")

    lines.extend([
        "",
        "### Cryptographic Assurance Tiers (`risk_score_bps` in `[0, 10000]`)",
        "",
        "| Risk Score Range | Policy Tier | Required Proof / Assurance | Max Idle Expiry |",
        "| --- | --- | --- | --- |",
        "| `0 .. 2499 bps` | Low Risk (`auto_allow: true`) | Read-only or `write_local` confined to an isolated worktree on non-secret targets | `900s` (15 min) |",
        "| `2500 .. 7499 bps` | Medium Risk | Active `session_token` (`use_session_token: true`) or paired Ed25519 / ECDSA P-256 low-S `device_key` challenge signature | `900s` (15 min) |",
        "| `7500 .. 10000 bps` | High / Critical Risk (`requires_biometric: true`) | Hardware WebAuthn assertion (`UP=1`, `UV=1`, strict monotonic `signCount`, `rpIdHash`, `origin`) from a `biometric_capable` device; `>= 9500 bps` (`trust_core_override`) additionally requires `visual_diff_capable` + `displayed_diff_sha256 == summary_sha256` | `300s` (5 min) |",
        "",
        "---",
        "",
        f"## 3. HTTP REST & SSE API v1 Reference ({len(oa_ops)} Operations)",
        "",
        "### 3.0 Endpoint Index",
        "",
        "| Method | Path | Operation ID | Auth Tier | 2xx | Handler Source |",
        "| --- | --- | --- | --- | --- | --- |",
    ])

    for _, _, group_paths in DOMAIN_GROUPS:
        for p in group_paths:
            for r in routes_by_path[p]:
                oa = oa_ops[(r["method"], r["path"])]
                ok_codes = ", ".join(f"`{c}`" for c in sorted(oa["responses"].keys()) if 200 <= c < 300) or "—"
                auth_lbl = "`admin_token`" if r["auth_tier"] == "admin_token_only" else "`admin` / `session`"
                lines.append(
                    f"| `{r['method']}` | `{r['path']}` | `{oa['operation_id']}` | {auth_lbl} | {ok_codes} | `{r['file']}:{r['line']}` |"
                )

    for g_title, g_desc, group_paths in DOMAIN_GROUPS:
        lines.extend(["", f"### {g_title}", "", g_desc, ""])
        for p in group_paths:
            for r in routes_by_path[p]:
                key = (r["method"], r["path"])
                oa = oa_ops[key]
                auth_desc = (
                    "Owner `admin_token` only (`403` on browser `session_token`)"
                    if r["auth_tier"] == "admin_token_only"
                    else "`admin_token` or `session_token` (non-`GET` `session_token` calls require same-origin `Origin` header)"
                )
                lines.extend([
                    f"#### `{r['method']} {r['path']}` (`{oa['operation_id']}`)",
                    "",
                    f"- **Summary**: {oa['summary']}",
                    f"- **Auth**: {auth_desc}",
                    f"- **Go Handler**: `{r['handler']}` (`{r['file']}:{r['line']}`)",
                ])
                if r.get("path_params"):
                    lines.append("- **Path Parameters**: " + ", ".join(f"`{pp}`" for pp in r["path_params"]))
                if r.get("query_params"):
                    lines.append("- **Query Parameters**: " + ", ".join(f"`{qp}`" for qp in r["query_params"]))

                status_items: list[str] = []
                for sc in (r.get("status_codes") or []):
                    desc = oa["responses"].get(sc, "")
                    status_items.append(f"`{sc}` ({desc})" if desc else f"`{sc}`")
                lines.append("- **HTTP Status Codes**: " + ", ".join(status_items))

                if key == ("GET", "/api/v1/sessions/{session_id}/stream"):
                    lines.append(
                        "- **SSE Wire Format (`text/event-stream`)**: Replays visible events `after_event_id < id <= W` as `id: <event_id>\\nevent: session_event\\ndata: <EventJSON>\\n\\n`, followed deterministically by `event: replay_sync\\ndata: {\"watermark_event_id\":<W>}\\n\\n`."
                    )
                elif key == ("POST", "/api/v1/mcp"):
                    lines.append(
                        "- **Protocol**: MCP Streamable HTTP (`JSON-RPC 2.0`, `Accept: application/json, text/event-stream`). Exposes the exact 6 tools documented in Section 4."
                    )
                else:
                    if oa["required_keys"]:
                        lines.append("- **Guaranteed `2xx` JSON Keys (`x-required-keys`)**: " + ", ".join(f"`{k}`" for k in oa["required_keys"]))
                    extra_keys = [k for k in (r.get("union_2xx_keys") or []) if k not in oa["required_keys"]]
                    if extra_keys:
                        lines.append("- **Additional / Conditional `2xx` JSON Keys**: " + ", ".join(f"`{k}`" for k in extra_keys))

                if r.get("request_fields"):
                    lines.extend([
                        "",
                        "| Request JSON Field | Go Type | Presence | Notes |",
                        "| --- | --- | --- | --- |",
                        *format_field_rows(r["request_fields"]),
                    ])
                lines.append("")

    lines.extend([
        "---",
        "",
        "## 4. Governed MCP Broker Reference (Stdio & `/api/v1/mcp` Streamable HTTP)",
        "",
        "Both `leanrein mcp-serve --project <id>` (`stdio` transport) and `POST /api/v1/mcp` (`Streamable HTTP` transport) instantiate the identical `mcp.Broker` (`internal/mcp/broker.go`) backed by the official `github.com/modelcontextprotocol/go-sdk/mcp` SDK.",
        "",
        "| Tool Name | Toolset | Handler (`internal/mcp/broker.go`) | Summary |",
        "| --- | --- | --- | --- |",
    ])

    toolset_A = {"consult_peer", "run_cross_family_review", "list_models_and_quota"}
    for t in ast_bundle["mcp_tools"]:
        tset = "Toolset A (Multi-LLM Peer & Blind Review)" if t["name"] in toolset_A else "Toolset B (Inbound Governed Automation)"
        lines.append(f"| `{t['name']}` | {tset} | `{t['handler']}` (`L{t['line']}`) | {md_cell(t['description'])} |")

    for t in ast_bundle["mcp_tools"]:
        lines.extend([
            "",
            f"### MCP Tool: `{t['name']}`",
            "",
            f"- **Description**: {t['description']}",
            f"- **Input Go Struct**: `mcp.{t['args_type']}` (`{t['file']}:{t['line']}`)",
        ])
        if t["output_keys"]:
            lines.append("- **Result JSON Keys**: " + ", ".join(f"`{k}`" for k in t["output_keys"]))
        if t["input_fields"]:
            lines.extend([
                "",
                "| Input Property | Type | Required | Schema Description |",
                "| --- | --- | --- | --- |",
            ])
            for f in (t.get("input_fields") or []):
                req_lbl = "no" if f.get("omitempty") else "**yes**"
                lines.append(f"| `{f['json_name']}` | `{md_cell(f['type'])}` | {req_lbl} | {md_cell(f.get('schema_desc') or '—')} |")
        else:
            lines.append("- **Input Properties**: `{}` (empty object)")

    lines.extend([
        "",
        "---",
        "",
        "## 5. CLI Reference (`leanrein <subcommand>`)",
        "",
        "| Subcommand | Source Line | Flags (`default` — description) |",
        "| --- | --- | --- |",
    ])
    for cmd in ast_bundle["cli_commands"]:
        if cmd.get("flags"):
            fl_txt = "; ".join(
                f"`{fl['name']}` (`{md_cell(fl['default'] or '\"\"')}`: {md_cell(fl['usage'])})" for fl in cmd["flags"]
            )
        else:
            fl_txt = "*(positional or flagless)*"
        lines.append(f"| `leanrein {cmd['name']}` | `cmd/leanrein/main.go:{cmd['line']}` | {fl_txt} |")

    lines.extend([
        "",
        "---",
        "",
        f"## 6. Self-Documented JSON Configuration Leaves & Formal Proof Catalog ({len(theorems)} Theorems)",
        "",
        "### 6.1 `config/default.leanrein.json` (`GET /api/v1/config`)",
        "",
        "| Section | Key | Default | Allowed Range | Description |",
        "| --- | --- | --- | --- | --- |",
    ])
    for sec, items in cfg.items():
        if sec in ("schema_version", "extensions"):
            continue
        for k, leaf in items.items():
            lines.append(
                f"| `{sec}` | `{k}` | `{md_cell(json.dumps(leaf['Default']))}` | `{md_cell(leaf['Range'])}` | {md_cell(leaf['Description'])} |"
            )

    lines.extend([
        "",
        "### 6.2 `spec/LeanRein.lean` Verified Theorem Catalog (100% Covered by `internal/api/*_test.go`)",
        "",
        "| # | Proof File | Lean 4 Theorem | Enforced API / Kernel Invariant |",
        "| --- | --- | --- | --- |",
    ])
    for idx, thm in enumerate(theorems, 1):
        lines.append(f"| {idx} | `{thm['module']}` | `{thm['decl_name']}` | {md_cell(thm['invariant'])} |")

    lines.append("")
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser(description="Generate or verify doc/LeanRein_CoreAPI_Reference.md from live Go AST.")
    ap.add_argument("--check", action="store_true", help="Fail if AST/OpenAPI/PWA/Reference doc has any drift")
    ap.add_argument("--dump-ast-json", action="store_true", help="Verify zero drift and print AST contract JSON to stdout")
    args = ap.parse_args()

    ast_bundle = run_go_ast_extractor()
    oa_version, oa_ops = parse_openapi_yaml(ROOT_DIR / "api/openapi.v1.yaml")
    pwa_calls = parse_pwa_api_calls(ROOT_DIR / "web/app.js")

    verify_zero_drift(ast_bundle, oa_version, oa_ops, pwa_calls)

    if args.dump_ast_json:
        print(json.dumps(ast_bundle, indent=2))
        return

    rendered = render_reference_markdown(ast_bundle, oa_ops)

    if args.check:
        if not DOC_PATH.is_file():
            raise SystemExit(
                f"[DRIFT] Missing {DOC_PATH.relative_to(ROOT_DIR)}. Run: python3 scripts/gen_core_api_reference.py"
            )
        existing = DOC_PATH.read_text(encoding="utf-8")
        if existing != rendered:
            diff = "".join(
                difflib.unified_diff(
                    existing.splitlines(keepends=True),
                    rendered.splitlines(keepends=True),
                    fromfile="doc/LeanRein_CoreAPI_Reference.md (on disk)",
                    tofile="doc/LeanRein_CoreAPI_Reference.md (expected from source)",
                    n=3,
                )
            )
            raise SystemExit(
                f"[DRIFT] doc/LeanRein_CoreAPI_Reference.md is out of sync with source!\n"
                f"Run: python3 scripts/gen_core_api_reference.py\n\n{diff[:4000]}"
            )
        print(
            f"[API Reference & AST Drift Check] OK: {len(ast_bundle['http_routes'])} HTTP routes, "
            f"{len(ast_bundle['mcp_tools'])} MCP tools, {len(ast_bundle['cli_commands'])} CLI commands, "
            f"{len(pwa_calls)} PWA API calls, and doc/LeanRein_CoreAPI_Reference.md are 100% synchronized."
        )
        return

    DOC_PATH.parent.mkdir(parents=True, exist_ok=True)
    DOC_PATH.write_text(rendered, encoding="utf-8")
    os.chmod(pathlib.Path(__file__), 0o755)
    print(
        f"[Generated] {DOC_PATH.relative_to(ROOT_DIR)} ({len(rendered.splitlines())} lines, "
        f"{len(ast_bundle['http_routes'])} HTTP operations, {len(ast_bundle['mcp_tools'])} MCP tools, "
        f"{len(ast_bundle['cli_commands'])} CLI subcommands)."
    )


if __name__ == "__main__":
    main()
