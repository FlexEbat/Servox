package main

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
)

type spot struct {
	Kind      string
	Line, Col int
}

// A staged marker is distinct from an arbitrary first statement. This prevents
// an uninstrumented binary or a partially rewritten tree from looking covered.
func isMarker(s ast.Stmt) bool {
	a, ok := s.(*ast.AssignStmt)
	if !ok || len(a.Lhs) != 1 || len(a.Rhs) != 1 {
		return false
	}
	id, ok := a.Lhs[0].(*ast.Ident)
	n, isInt := a.Rhs[0].(*ast.BasicLit)
	return ok && id.Name == "_" && isInt && n.Kind == token.INT && n.Value == "0"
}
func points(src []byte) ([]spot, error) {
	set := token.NewFileSet()
	f, e := parser.ParseFile(set, "instrumented.go", src, parser.SkipObjectResolution)
	if e != nil {
		return nil, e
	}
	var out []spot
	record := func(kind string, list []ast.Stmt, index int, wantReturn bool) {
		if e != nil {
			return
		}
		if index >= len(list) {
			e = fmt.Errorf("missing %s marker", kind)
			return
		}
		stmt := list[index]
		_, ret := stmt.(*ast.ReturnStmt)
		if wantReturn && !ret || !wantReturn && !isMarker(stmt) {
			e = fmt.Errorf("unexpected %s marker at %s", kind, set.Position(stmt.Pos()))
			return
		}
		p := set.Position(stmt.Pos())
		out = append(out, spot{kind, p.Line, p.Column})
	}
	afterRanges := func(list []ast.Stmt) {
		for i, s := range list {
			if isRange(s) {
				record("branch", list, i+1, false)
			}
		}
	}
	ast.Inspect(f, func(node ast.Node) bool {
		if e != nil {
			return false
		}
		switch n := node.(type) {
		case *ast.FuncDecl:
			if n.Body != nil {
				record("function", n.Body.List, 0, false)
			}
		case *ast.FuncLit:
			if len(n.Body.List) > 0 {
				if first, ok := n.Body.List[0].(*ast.IfStmt); ok {
					record("branch", first.Body.List, 0, true)
					record("branch", n.Body.List, 1, true)
					return true
				}
			}
			record("function", n.Body.List, 0, false)
		case *ast.CaseClause:
			record("branch", n.Body, 0, false)
			afterRanges(n.Body)
		case *ast.CommClause:
			record("branch", n.Body, 0, false)
			afterRanges(n.Body)
		case *ast.RangeStmt:
			record("branch", n.Body.List, 0, false)
		case *ast.BlockStmt:
			afterRanges(n.List)
		}
		return true
	})
	return out, e
}
func inventory(file string, to io.Writer) error {
	root, e := os.OpenRoot(filepath.Dir(file))
	if e != nil {
		return e
	}
	defer func() { _ = root.Close() }()
	src, e := root.ReadFile(filepath.Base(file))
	if e != nil {
		return e
	}
	list, e := points(src)
	if e != nil {
		return e
	}
	return json.NewEncoder(to).Encode(list)
}
