// Command branchprobe adds observable coverage counters in a disposable source copy.
// The production checkout and the test suite are never rewritten.
package main

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
)

func marker() ast.Stmt {
	return &ast.AssignStmt{Lhs: []ast.Expr{ast.NewIdent("_")}, Tok: token.ASSIGN, Rhs: []ast.Expr{&ast.BasicLit{Kind: token.INT, Value: "0"}}}
}
func enter(block *ast.BlockStmt) { block.List = append([]ast.Stmt{marker()}, block.List...) }

// Once-wrapped conditions evaluate their original expression exactly once,
// including the original short-circuit semantics.
func condition(expr ast.Expr) ast.Expr {
	yes := &ast.ReturnStmt{Results: []ast.Expr{ast.NewIdent("true")}}
	no := &ast.ReturnStmt{Results: []ast.Expr{ast.NewIdent("false")}}
	ft := &ast.FuncType{Params: &ast.FieldList{List: []*ast.Field{{Names: []*ast.Ident{ast.NewIdent("observed")}, Type: ast.NewIdent("bool")}}}, Results: &ast.FieldList{List: []*ast.Field{{Type: ast.NewIdent("bool")}}}}
	f := &ast.FuncLit{Type: ft, Body: &ast.BlockStmt{List: []ast.Stmt{&ast.IfStmt{Cond: ast.NewIdent("observed"), Body: &ast.BlockStmt{List: []ast.Stmt{yes}}}, no}}}
	return &ast.CallExpr{Fun: f, Args: []ast.Expr{&ast.CallExpr{Fun: ast.NewIdent("bool"), Args: []ast.Expr{expr}}}}
}
func cases(body *ast.BlockStmt) {
	fallback := false
	for _, s := range body.List {
		c := s.(*ast.CaseClause)
		if c.List == nil {
			fallback = true
		}
		c.Body = append([]ast.Stmt{marker()}, c.Body...)
	}
	if !fallback {
		body.List = append(body.List, &ast.CaseClause{Body: []ast.Stmt{marker()}})
	}
}
func isRange(s ast.Stmt) bool {
	for {
		l, ok := s.(*ast.LabeledStmt)
		if !ok {
			break
		}
		s = l.Stmt
	}
	_, ok := s.(*ast.RangeStmt)
	return ok
}
func rangeExits(list []ast.Stmt) []ast.Stmt {
	var out []ast.Stmt
	for _, s := range list {
		out = append(out, s)
		if isRange(s) {
			out = append(out, marker())
		}
	}
	return out
}
func instrument(name string, src []byte) ([]byte, error) {
	set := token.NewFileSet()
	f, e := parser.ParseFile(set, name, src, parser.ParseComments|parser.SkipObjectResolution)
	if e != nil {
		return nil, e
	}
	// Gather before rewriting so the probe's own implementation is not instrumented.
	var nodes []ast.Node
	ast.Inspect(f, func(n ast.Node) bool {
		if n != nil {
			nodes = append(nodes, n)
		}
		return true
	})
	for i := len(nodes) - 1; i >= 0; i-- {
		switch n := nodes[i].(type) {
		case *ast.FuncDecl:
			if n.Body != nil {
				enter(n.Body)
			}
		case *ast.FuncLit:
			enter(n.Body)
		case *ast.IfStmt:
			n.Cond = condition(n.Cond)
		case *ast.ForStmt:
			if n.Cond != nil {
				n.Cond = condition(n.Cond)
			}
		case *ast.SwitchStmt:
			cases(n.Body)
		case *ast.TypeSwitchStmt:
			cases(n.Body)
		case *ast.RangeStmt:
			enter(n.Body)
		case *ast.CaseClause:
			n.Body = rangeExits(n.Body)
		case *ast.CommClause:
			n.Body = append([]ast.Stmt{marker()}, rangeExits(n.Body)...)
		case *ast.BlockStmt:
			n.List = rangeExits(n.List)
		}
	}
	var b bytes.Buffer
	if e := format.Node(&b, set, f); e != nil {
		return nil, e // servox-cov:uncovered: The writer is an infallible bytes.Buffer and the input is a parsed, structurally valid Go AST.
	}
	return format.Source(b.Bytes())
}
func rewrite(file string) error {
	root, e := os.OpenRoot(filepath.Dir(file))
	if e != nil {
		return e
	}
	defer func() { _ = root.Close() }()
	name := filepath.Base(file)
	src, e := root.ReadFile(name)
	if e != nil {
		return e
	}
	modified, e := instrument(name, src)
	if e != nil {
		return e
	}
	return root.WriteFile(name, modified, 0600)
}
func main() {
	if len(os.Args) == 2 && os.Args[1] == "--lex" {
		if e := lex(os.Stdin, os.Stdout); e != nil {
			_, _ = fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		return
	}

	if len(os.Args) == 3 && os.Args[1] == "--points" {
		if e := inventory(os.Args[2], os.Stdout); e != nil {
			_, _ = fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 2 {
		_, _ = fmt.Fprintln(os.Stderr, "usage: branchprobe STAGED_FILE.go")
		os.Exit(2)
	}
	if e := rewrite(os.Args[1]); e != nil {
		_, _ = fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
