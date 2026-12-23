package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestObservableDecisionsAndArms(t *testing.T) {
	src := `package p
 func f(items []int, v any) int {
  n:=0
  for i:=0;i<2;i++{if len(items)>0{n+=i}}
  for _,i:=range items {n+=i}
  switch n{case 0:n++;case 1:n-=1}
  switch v.(type){case string:n++;default:n--}
  g:=func(){if n==2{n++}}
  g()
  return n
 }
 func declaration()
 `
	out, e := instrument("code.go", []byte(src))
	if e != nil {
		t.Fatal(e)
	}
	f, e := parser.ParseFile(token.NewFileSet(), "out.go", out, 0)
	if e != nil {
		t.Fatal(e)
	}
	var wrappers, defaults int
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			if f, ok := x.Fun.(*ast.FuncLit); ok && len(f.Type.Params.List) == 1 {
				wrappers++
			}
		case *ast.CaseClause:
			if x.List == nil {
				defaults++
			}
		}
		return true
	})
	if wrappers != 3 || defaults != 2 || !strings.Contains(string(out), "_ = 0") {
		t.Fatalf("incomplete probes: wrappers %d, defaults %d: %s", wrappers, defaults, out)
	}
}
func TestRewriteRejectsMissingFilesAndMalformedGo(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "one.go")
	if e := rewrite(f); e == nil {
		t.Fatal("missing source accepted")
	}
	if e := os.WriteFile(f, []byte("not go"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := rewrite(f); e == nil {
		t.Fatal("malformed source accepted")
	}
	if e := os.WriteFile(f, []byte("package sample\nfunc Value() int{return 1}\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := rewrite(f); e != nil {
		t.Fatal(e)
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = root.Close() }()
	b, e := root.ReadFile("one.go")
	if e != nil || !strings.Contains(string(b), "_ = 0") {
		t.Fatalf("missing function probe: %s, %v", b, e)
	}
}
