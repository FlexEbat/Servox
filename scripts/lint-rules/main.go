// Command lint-rules checks project-specific source contracts not covered by golangci-lint.
package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

var workMarker = regexp.MustCompile(`\b(?:TO` + `DO|FIX` + `ME)\b`)
var stub = regexp.MustCompile(`(?i)\b(?:not impl` + `emented|unimpl` + `emented)\b`)

func inspectFile(filename string, source []byte) ([]string, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filename, source, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	var problems []string
	report := func(pos token.Pos, reason string) {
		problems = append(problems, fmt.Sprintf("%s: %s", fset.Position(pos), reason))
	}
	for _, c := range f.Comments {
		if workMarker.MatchString(c.Text()) {
			report(c.Pos(), "unfinished work marker")
		}
	}
	names := map[string]string{}
	for _, im := range f.Imports {
		pkg, _ := strconv.Unquote(im.Path.Value)
		alias := path.Base(pkg)
		if im.Name != nil {
			alias = im.Name.Name
		}
		names[alias] = pkg
	}
	isTest := strings.HasSuffix(filename, "_test.go")
	dict := strings.HasPrefix(filepath.ToSlash(filename), "internal/i18n/")
	// Imports and package-wide validity are checked by vet/build. Here only the
	// binding of local variable uses and constants in this file is required.
	info := &types.Info{Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}}
	cfg := types.Config{Error: func(error) {}}
	_, _ = cfg.Check(f.Name.Name, fset, []*ast.File{f}, info)
	values := map[types.Object][]ast.Expr{}
	ast.Inspect(f, func(node ast.Node) bool {
		switch def := node.(type) {
		case *ast.AssignStmt:
			for i, a := range def.Lhs {
				if id, ok := a.(*ast.Ident); ok && info.ObjectOf(id) != nil && i < len(def.Rhs) {
					values[info.ObjectOf(id)] = append(values[info.ObjectOf(id)], def.Rhs[i])
				}
			}
		case *ast.ValueSpec:
			for i, id := range def.Names {
				if info.ObjectOf(id) != nil && i < len(def.Values) {
					values[info.ObjectOf(id)] = append(values[info.ObjectOf(id)], def.Values[i])
				}
			}
		}
		return true
	})
	var constant func(ast.Expr) bool
	constant = func(e ast.Expr) bool {
		switch v := e.(type) {
		case *ast.BasicLit:
			return true
		case *ast.Ident:
			_, ok := info.ObjectOf(v).(*types.Const)
			return ok
		case *ast.BinaryExpr:
			return constant(v.X) && constant(v.Y)
		case *ast.ParenExpr:
			return constant(v.X)
		}
		return false
	}
	var dynamic func(ast.Expr, map[types.Object]bool) bool
	dynamic = func(arg ast.Expr, seen map[types.Object]bool) bool {
		switch a := arg.(type) {
		case *ast.ParenExpr:
			return dynamic(a.X, seen)
		case *ast.BinaryExpr:
			return a.Op == token.ADD && !constant(a)
		case *ast.CallExpr:
			if sel, ok := a.Fun.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && names[id.Name] == "fmt" && strings.HasPrefix(sel.Sel.Name, "Sprint") {
					return true
				}
			}
		case *ast.Ident:
			if info.ObjectOf(a) != nil && !seen[info.ObjectOf(a)] {
				seen[info.ObjectOf(a)] = true
				for _, rhs := range values[info.ObjectOf(a)] {
					if dynamic(rhs, seen) {
						return true
					}
				}
			}
		}
		return false
	}
	ast.Inspect(f, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.BasicLit:
			if n.Kind != token.STRING {
				return true
			}
			v, _ := strconv.Unquote(n.Value)
			if !isTest && !dict && strings.IndexFunc(v, func(r rune) bool { return unicode.In(r, unicode.Cyrillic) }) >= 0 {
				report(n.Pos(), "move Cyrillic text to the default dictionary")
			}
			if !isTest && stub.MatchString(v) {
				report(n.Pos(), "unfinished implementation placeholder")
			}
		case *ast.CallExpr:
			if fn, ok := n.Fun.(*ast.SelectorExpr); ok {
				if strings.HasPrefix(filepath.ToSlash(filename), "internal/store/") {
					qi := -1
					switch fn.Sel.Name {
					case "Query", "QueryRow", "Exec", "Prepare":
						qi = 0
					case "QueryContext", "QueryRowContext", "ExecContext", "PrepareContext":
						qi = 1
					}
					if qi >= 0 && qi < len(n.Args) && dynamic(n.Args[qi], map[types.Object]bool{}) {
						report(n.Args[qi].Pos(), "storage queries must use placeholders rather than dynamic SQL")
					}
				}
				if pkg, ok := fn.X.(*ast.Ident); ok && names[pkg.Name] == "os/exec" && (fn.Sel.Name == "Command" || fn.Sel.Name == "CommandContext") {
					for _, arg := range n.Args {
						if dynamic(arg, map[types.Object]bool{}) {
							report(arg.Pos(), "do not construct shell commands by formatting or concatenation")
						}
					}
				}
			}
		}
		return true
	})
	return problems, nil
}
func run() error { return inspectTree(".") }

func inspectTree(directory string) error {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	for _, dir := range []string{"cmd", "internal", "scripts", "web"} {
		err = fs.WalkDir(root.FS(), dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "node_modules" || d.Name() == "dist" {
					return fs.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(p, ".go") {
				return nil
			}
			b, e := root.ReadFile(p)
			if e != nil {
				return e
			}
			v, e := inspectFile(p, b)
			if e != nil {
				return e
			}
			if len(v) > 0 {
				return fmt.Errorf("%s", strings.Join(v, "\n"))
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
