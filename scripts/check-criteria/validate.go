package main

import (
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"io/fs"
	"path"
	"regexp"
	"servox/internal/i18n"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

var idRE = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])S([a-z0-9]+)[._]([1-9][0-9]*)`)
var secRE = regexp.MustCompile(`^##\s+15[.)]\s+\S`)
var sliceRE = regexp.MustCompile(`(?i)^###\s+(\S+)\s+([a-z0-9]+)(?:\s*[:.]|\s*$)`)
var numbered = regexp.MustCompile(`^([1-9][0-9]*)[.)]\s+(.+)`)
var exempt = regexp.MustCompile(`(?i)\((?:manual|` + i18n.SpecRUManual + `|CI\s*:\s*[^()]+)\)\s*$`)

type Criterion struct {
	ID     string
	Exempt bool
}

func Criteria(source string) ([]Criterion, error) {
	var out []Criterion
	scope, accept := false, false
	label := ""
	seen := map[string]bool{}
	last := 0
	var id, body string
	var fence byte
	fenceLen := 0
	finish := func() {
		if id != "" {
			out = append(out, Criterion{id, exempt.MatchString(body)})
			id = ""
			body = ""
		}
	}
	for _, line := range strings.Split(strings.ReplaceAll(source, "\r\n", "\n"), "\n") {
		s := strings.TrimSpace(line)
		if len(s) >= 3 && (s[0] == '`' || s[0] == '~') {
			n := 0
			for n < len(s) && s[n] == s[0] {
				n++
			}
			if n >= 3 {
				if fence == 0 {
					fence = s[0]
					fenceLen = n
				} else if s[0] == fence && n >= fenceLen && strings.TrimSpace(s[n:]) == "" {
					fence = 0
				}
				continue
			}
		}
		if fence != 0 {
			continue
		}
		if !scope {
			if secRE.MatchString(s) {
				scope = true
			}
			continue
		}
		if strings.HasPrefix(s, "## ") || strings.HasPrefix(s, "# ") {
			finish()
			break
		}
		if strings.HasPrefix(s, "### ") {
			finish()
			if label != "" && last == 0 {
				return nil, fmt.Errorf("slice %s lacks criteria", label)
			}
			label = ""
			accept = false
			last = 0
			m := sliceRE.FindStringSubmatch(s)
			if len(m) > 0 {
				switch strings.ToLower(m[1]) {
				case "slice", i18n.SpecRUSlice, i18n.SpecRUSliceAlt:
					label = strings.ToUpper(m[2])
					if seen[label] {
						return nil, fmt.Errorf("duplicate slice %s", label)
					}
					seen[label] = true
				}
			}
			continue
		}
		if label == "" {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(strings.Trim(strings.TrimSpace(s), "*#: ")))
		if k == "acceptance criteria" || k == i18n.SpecRUAcceptance || k == i18n.SpecRUAcceptanceAlt {
			accept = true
			continue
		}
		if !accept {
			continue
		}
		if strings.HasPrefix(s, "**") || strings.HasPrefix(s, "#### ") || s == "---" {
			finish()
			accept = false
			continue
		}
		if m := numbered.FindStringSubmatch(s); m != nil {
			finish()
			n, e := strconv.Atoi(m[1])
			if e != nil || n != last+1 {
				return nil, fmt.Errorf("slice %s: expected item %d, got %s", label, last+1, m[1])
			}
			last = n
			id = "S" + label + "." + m[1]
			body = m[2]
		} else if id != "" && s != "" {
			body += " " + s
		}
	}
	finish()
	if !scope || len(out) == 0 || label != "" && last == 0 {
		return nil, fmt.Errorf("missing section 15 or slice acceptance criteria")
	}
	return out, nil
}
func remember(s string, seen map[string]bool) {
	for _, m := range idRE.FindAllStringSubmatch(s, -1) {
		seen["S"+strings.ToUpper(m[1])+"."+m[2]] = true
	}
}

// The Go runner treats Testlowercase as an ordinary helper, not a test.
func runnable(name string) bool {
	for _, prefix := range []string{"Test", "Fuzz"} {
		if tail, ok := strings.CutPrefix(name, prefix); ok {
			first, _ := utf8.DecodeRuneInString(tail)
			return name != "TestMain" && !unicode.IsLower(first)
		}
	}
	return false
}

// Type-check the test file against the registration part of testing's API.
// The importer is entirely in-memory: the pure validator never loads modules,
// executes a test or reads a checkout. Unrelated unresolved types are harmless.
func testingAPI() (*types.Package, *types.Func) {
	p := types.NewPackage("testing", "testing")
	named := func(name string) *types.Named {
		obj := types.NewTypeName(token.NoPos, p, name, nil)
		typ := types.NewNamed(obj, types.NewStruct(nil, nil), nil)
		p.Scope().Insert(obj)
		return typ
	}
	t, f := named("T"), named("F")
	variable := func(typ types.Type) *types.Var { return types.NewVar(token.NoPos, p, "", typ) }
	tp := types.NewPointer(t)
	callback := types.NewSignatureType(nil, nil, nil, types.NewTuple(variable(tp)), nil, false)
	run := types.NewFunc(token.NoPos, p, "Run", types.NewSignatureType(variable(tp), nil, nil, types.NewTuple(variable(types.Typ[types.String]), variable(callback)), types.NewTuple(variable(types.Typ[types.Bool])), false))
	t.AddMethod(run)
	f.AddMethod(types.NewFunc(token.NoPos, p, "Fuzz", types.NewSignatureType(variable(types.NewPointer(f)), nil, nil, types.NewTuple(variable(types.Universe.Lookup("any").Type())), nil, false)))
	p.MarkComplete()
	return p, run
}

var testingPkg, testingRun = testingAPI()

type traceImporter struct{}

func (traceImporter) Import(name string) (*types.Package, error) {
	if name == "testing" {
		return testingPkg, nil
	}
	return nil, fmt.Errorf("non-testing import %q is not needed for test discovery", name)
}
func goNames(filename, source string, seen map[string]bool) error {
	set := token.NewFileSet()
	f, e := parser.ParseFile(set, filename, source, parser.SkipObjectResolution)
	if e != nil {
		return e
	}
	info := types.Info{Defs: map[*ast.Ident]types.Object{}, Selections: map[*ast.SelectorExpr]*types.Selection{}}
	cfg := types.Config{Importer: traceImporter{}, Error: func(error) {}}
	_, _ = cfg.Check("trace/local", set, []*ast.File{f}, &info)
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || !runnable(fn.Name.Name) || fn.Body == nil {
			continue
		}
		obj, ok := info.Defs[fn.Name].(*types.Func)
		if !ok {
			return fmt.Errorf("%s: Go runner cannot register %s", filename, fn.Name.Name)
		}
		sig := obj.Signature()
		handle := "T"
		if strings.HasPrefix(fn.Name.Name, "Fuzz") {
			handle = "F"
		}
		if sig.Params().Len() != 1 || sig.Results().Len() != 0 || sig.TypeParams().Len() != 0 || !types.Identical(sig.Params().At(0).Type(), types.NewPointer(testingPkg.Scope().Lookup(handle).Type())) {
			continue
		}
		remember(strings.TrimPrefix(strings.TrimPrefix(fn.Name.Name, "Test"), "Fuzz"), seen)
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			c, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := c.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pick := info.Selections[sel]
			if pick == nil || pick.Obj() != testingRun {
				return true
			}
			i := 0
			if pick.Kind() == types.MethodExpr {
				i = 1
			}
			if len(c.Args) != i+2 {
				return true
			}
			lit, ok := c.Args[i].(*ast.BasicLit)
			if ok && lit.Kind == token.STRING {
				v, _ := strconv.Unquote(lit.Value)
				remember(v, seen)
			}
			return true
		})
	}
	return nil
}

type tok struct {
	kind byte
	v    string
}

// JavaScript uses '/' for division and for regular expressions. A pattern
// body (including quote marks, escaped slashes and character classes) is one
// data token, not a series of possible test calls.
func regexpCanStart(ts []tok) bool {
	if len(ts) == 0 {
		return true
	}
	prev := ts[len(ts)-1]
	if prev.kind == 'i' {
		return strings.Contains(" return throw case delete void typeof new in of yield await instanceof else do ", " "+prev.v+" ")
	}
	if prev.kind != 'p' {
		return false
	}
	if prev.v != ")" {
		return prev.v != "]" && prev.v != "." && (prev.v[0] < '0' || prev.v[0] > '9')
	}
	// A slash after an ordinary call is division. After the condition of a
	// control statement it can start a new expression statement.
	depth := 1
	for i := len(ts) - 2; i > 0; i-- {
		switch ts[i] {
		case tok{'p', ")"}:
			depth++
		case tok{'p', "("}:
			depth--
			if depth == 0 {
				return ts[i-1].kind == 'i' && strings.Contains(" if while for with switch catch ", " "+ts[i-1].v+" ")
			}
		}
	}
	return false
}

func regexpEnd(src string, start int) int {
	escaped, class := false, false
	for offset, r := range src[start+1:] {
		pos := start + 1 + offset
		if r == '\n' || r == '\r' || r == '\u2028' || r == '\u2029' {
			return pos // unfinished pattern; do not eat the following source line
		}
		if escaped {
			escaped = false
			continue
		}
		switch r {
		case '\\':
			escaped = true
		case '[':
			class = true
		case ']':
			class = false
		case '/':
			if !class {
				end := pos + 1
				for end < len(src) && strings.ContainsRune("dgimsuvy", rune(src[end])) {
					end++
				}
				return end
			}
		}
	}
	return len(src)
}

func jsTokens(src string) []tok {
	var out []tok
	push := func(t tok) { out = append(out, t) }
	for i := 0; i < len(src); {
		c := src[i]
		if unicode.IsSpace(rune(c)) {
			i++
			continue
		}
		if strings.HasPrefix(src[i:], "//") {
			j := strings.IndexByte(src[i:], '\n')
			if j < 0 {
				return out
			}
			i += j
			continue
		}
		if strings.HasPrefix(src[i:], "/*") {
			j := strings.Index(src[i+2:], "*/")
			if j < 0 {
				return out
			}
			i += j + 4
			continue
		}
		if c == '/' && regexpCanStart(out) {
			push(tok{'r', ""})
			i = regexpEnd(src, i)
			continue
		}
		if c == '"' || c == '\'' || c == '`' {
			j := i + 1
			for j < len(src) && src[j] != c {
				if src[j] == '\\' && j+1 < len(src) {
					j += 2
				} else {
					j++
				}
			}
			kind := byte('s')
			if c == '`' {
				kind = 'b'
			}
			push(tok{kind, src[i+1 : j]})
			i = j
			if i < len(src) {
				i++
			}
			continue
		}
		if c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			j := i + 1
			for j < len(src) && (src[j] == '_' || src[j] == '$' || src[j] >= 'a' && src[j] <= 'z' || src[j] >= 'A' && src[j] <= 'Z' || src[j] >= '0' && src[j] <= '9') {
				j++
			}
			push(tok{'i', src[i:j]})
			i = j
			continue
		}
		push(tok{'p', src[i : i+1]})
		i++
	}
	return out
}

// Index balanced expression groups and lexical blocks once. The recognizer
// then follows actual call/argument boundaries, not distances between tokens.
type jsSyntax struct {
	ts     []tok
	end    map[int]int
	scope  []int
	parent map[int]int
}

func syntax(ts []tok) jsSyntax {
	x := jsSyntax{ts, map[int]int{}, make([]int, len(ts)), map[int]int{}}
	var stack []int
	scope := 0
	for i, t := range ts {
		x.scope[i] = scope
		if t.kind != 'p' {
			continue
		}
		if strings.Contains("([{", t.v) {
			stack = append(stack, i)
			if t.v == "{" {
				x.parent[i+1] = scope
				scope = i + 1
			}
			continue
		}
		if close := strings.Index(")]}", t.v); close >= 0 && len(stack) > 0 {
			at := stack[len(stack)-1]
			if ts[at].v == "([{"[close:close+1] {
				stack = stack[:len(stack)-1]
				x.end[at] = i
				if t.v == "}" {
					scope = x.parent[at+1]
				}
			}
		}
	}
	return x
}
func (x jsSyntax) firstArgument(open int) []tok {
	end := x.end[open]
	for j := open + 1; j < end; j++ {
		if x.ts[j] == (tok{'p', ","}) && j+1 < end {
			return x.ts[open+1 : j]
		}
		if close, ok := x.end[j]; ok {
			j = close
		}
	}
	return nil
}

// Project only the shared expression grammar: literals, concatenation,
// grouping and opaque operands (including members/calls). go/parser supplies
// real precedence and distinguishes a string operand from its transformation.
// Unsupported JS operators cannot prove a title; no test code is executed.
func titlePrefix(ts []tok) string {
	var source strings.Builder
	for _, t := range ts {
		switch t.kind {
		case 's':
			source.WriteString(strconv.Quote(t.v))
		case 'b':
			prefix, _, dynamic := strings.Cut(t.v, "${")
			if dynamic {
				source.WriteString("(" + strconv.Quote(prefix) + " + unknown)")
			} else {
				source.WriteString(strconv.Quote(prefix))
			}
		case 'i', 'r':
			source.WriteString(" unknown ")
		default:
			if !strings.Contains("()+-*/%.[],0123456789", t.v) {
				return ""
			}
			source.WriteString(t.v)
		}
	}
	e, err := parser.ParseExpr(source.String())
	if err != nil {
		return ""
	}
	s, whole := staticPrefix(e)
	if !whole {
		s = strings.TrimRight(s, "0123456789")
	} // a dynamic digit could extend the final ID
	return s
}
func staticPrefix(e ast.Expr) (string, bool) {
	switch n := e.(type) {
	case *ast.BasicLit:
		if n.Kind == token.STRING {
			s, _ := strconv.Unquote(n.Value)
			return s, true
		}
	case *ast.ParenExpr:
		return staticPrefix(n.X)
	case *ast.BinaryExpr:
		if n.Op == token.ADD {
			left, whole := staticPrefix(n.X)
			if !whole {
				return left, false
			}
			right, complete := staticPrefix(n.Y)
			return left + right, complete
		}
	}
	return "", false
}

type bindKey struct {
	scope int
	name  string
}
type jsBindings map[bindKey]byte

func (x jsSyntax) binding(all jsBindings, at int, name string) byte {
	for scope := x.scope[at]; ; scope = x.parent[scope] {
		if v, ok := all[bindKey{scope, name}]; ok {
			return v
		}
		if scope == 0 {
			return 0
		}
	}
}

// Function parameters shadow imports even if they happen to have runner names.
// Only an actual parameter list for a body creates those local bindings.
func (x jsSyntax) parameterList(all jsBindings, scope, first, limit int, object bool) {
	for first < limit {
		end := first
		for end < limit && x.ts[end] != (tok{'p', ","}) {
			if close, ok := x.end[end]; ok {
				end = close
			}
			end++
		}
		i := first
		for i < end && x.ts[i] == (tok{'p', "."}) {
			i++
		} // rest parameter
		if object && i+1 < end && x.ts[i+1] == (tok{'p', ":"}) {
			i += 2
		}
		if i < end {
			t := x.ts[i]
			if t.kind == 'i' {
				all[bindKey{scope, t.v}] = 0
			} else if t == (tok{'p', "{"}) || t == (tok{'p', "["}) {
				x.parameterList(all, scope, i+1, x.end[i], t.v == "{")
			}
		}
		first = end + 1
	}
}
func (x jsSyntax) parameters(all jsBindings) {
	ts := x.ts
	for i, t := range ts {
		if t.kind == 'i' && i+3 < len(ts) && ts[i+1] == (tok{'p', "="}) && ts[i+2] == (tok{'p', ">"}) && ts[i+3] == (tok{'p', "{"}) {
			all[bindKey{i + 4, t.v}] = 0
		}
		end, ok := x.end[i]
		if t != (tok{'p', "("}) || !ok {
			continue
		}
		body := end + 1
		if body+1 < len(ts) && ts[body] == (tok{'p', "="}) && ts[body+1] == (tok{'p', ">"}) {
			body += 2
		} else if i == 0 || ts[i-1].kind != 'i' || strings.Contains(" if while switch for with ", " "+ts[i-1].v+" ") {
			continue
		}
		if body >= len(ts) || ts[body] != (tok{'p', "{"}) {
			continue
		}
		x.parameterList(all, body+1, i+1, end, false)
	}
}
func (x jsSyntax) fixture(all jsBindings, i int) bool {
	ts := x.ts
	if i >= len(ts) || ts[i].kind != 'i' {
		return false
	}
	base := x.binding(all, i, ts[i].v)
	i++
	if base == 'n' && i+1 < len(ts) && ts[i] == (tok{'p', "."}) && ts[i+1] == (tok{'i', "test"}) {
		base = 't'
		i += 2
	}
	if base != 't' {
		return false
	}
	for i+1 < len(ts) && ts[i] == (tok{'p', "."}) && ts[i+1] == (tok{'i', "extend"}) {
		i += 2
		if i < len(ts) && ts[i] == (tok{'p', "<"}) {
			depth := 1
			i++
			for i < len(ts) && depth > 0 {
				if end, ok := x.end[i]; ok {
					i = end
				} else if ts[i] == (tok{'p', "<"}) {
					depth++
				} else if ts[i] == (tok{'p', ">"}) {
					depth--
				}
				i++
			}
		}
		if i >= len(ts) || ts[i] != (tok{'p', "("}) || x.end[i] <= i+1 {
			return false
		}
		i = x.end[i] + 1
	}
	// A member, operator or second call can replace the runner. A complete
	// constant declaration may end with a semicolon, comma, block end or ASI.
	return i == len(ts) || ts[i] == (tok{'p', ";"}) || ts[i] == (tok{'p', ","}) || ts[i] == (tok{'p', "}"}) || ts[i].kind == 'i' && ts[i].v != "as" && ts[i].v != "satisfies" && ts[i].v != "in" && ts[i].v != "instanceof"
}

func jsNames(src string, seen map[string]bool) {
	ts := jsTokens(src)
	x := syntax(ts)
	// A named import can rename the runner. Never count unrelated imports or
	// object methods (in particular RegExp.test) as test registrations.
	bound := jsBindings{}
	explicitRunner := false
	var constants []int
	for i, t := range ts {
		// A locally defined lookalike is not evidence of a test. Be
		// conservative when a file reuses a possible runner name.
		if t.kind == 'i' && (t.v == "const" || t.v == "let" || t.v == "var" || t.v == "class" || t.v == "function") && i+1 < len(ts) && ts[i+1].kind == 'i' {
			bound[bindKey{x.scope[i], ts[i+1].v}] = 0
			if t.v == "const" && i+2 < len(ts) && ts[i+2] == (tok{'p', "="}) {
				constants = append(constants, i)
			}
		}
		if t.kind != 'i' || t.v != "import" {
			continue
		}
		if i+5 < len(ts) && ts[i+1].v == "*" && ts[i+2].v == "as" && ts[i+4].v == "from" {
			if runnerModule(ts[i+5]) {
				explicitRunner = true
				bound[bindKey{0, ts[i+3].v}] = 'n'
			} else {
				bound[bindKey{0, ts[i+3].v}] = 0
			}
			continue
		}
		if i+1 >= len(ts) || ts[i+1].v != "{" {
			continue
		}
		j := i + 2
		for j < len(ts) && ts[j].v != "}" {
			j++
		}
		if j+2 >= len(ts) || ts[j+1].v != "from" {
			continue
		}
		trusted := runnerModule(ts[j+2])
		explicitRunner = explicitRunner || trusted
		for k := i + 2; k < j; {
			orig := ts[k].v
			local := orig
			k++
			if k+1 < j && ts[k].v == "as" {
				local = ts[k+1].v
				k += 2
			}
			if trusted && (orig == "test" || orig == "it") {
				bound[bindKey{0, local}] = 't'
			} else {
				bound[bindKey{0, local}] = 0
			}
			if k < j && ts[k].v == "," {
				k++
			}
		}
	}
	// A file that explicitly imports its runner cannot silently acquire a
	// second, unimported alias. Global-style suites keep their conventional names.
	if !explicitRunner {
		for _, name := range []string{"test", "it"} {
			key := bindKey{0, name}
			if _, boundHere := bound[key]; !boundHere {
				bound[key] = 't'
			}
		}
	}
	x.parameters(bound)
	for _, i := range constants {
		if x.fixture(bound, i+3) {
			bound[bindKey{x.scope[i], ts[i+1].v}] = 't'
		}
	}
	for i := 0; i < len(ts); i++ {
		t := ts[i]
		if t.kind != 'i' {
			continue
		}
		isRunner := x.binding(bound, i, t.v) == 't'
		if i > 0 && ts[i-1] == (tok{'p', "."}) {
			isRunner = i >= 2 && (i == 2 || ts[i-3] != (tok{'p', "."})) && x.binding(bound, i, ts[i-2].v) == 'n' && (t.v == "test" || t.v == "it")
		}
		if !isRunner {
			continue
		}
		j := i + 1
		// These modifiers preserve test registration; skip/only/todo are not
		// accepted as evidence. test.describe is a suite rather than a test.
		for j+1 < len(ts) && ts[j].v == "." && (ts[j+1].v == "concurrent" || ts[j+1].v == "sequential") {
			j += 2
		}
		if j+1 < len(ts) && ts[j].v == "." && (ts[j+1].v == "each" || ts[j+1].v == "for") {
			j += 2
			if j >= len(ts) {
				continue
			}
			switch ts[j] {
			case tok{'p', "("}:
				end, ok := x.end[j]
				if !ok {
					continue
				}
				j = end + 1
			default:
				if ts[j].kind != 'b' {
					continue
				}
				j++
			}
		}
		if j < len(ts) && ts[j] == (tok{'p', "("}) {
			remember(titlePrefix(x.firstArgument(j)), seen)
			if end, ok := x.end[j]; ok {
				i = end
			} // Vitest and Playwright do not register tests inside test bodies.
		}
	}
}
func runnerModule(t tok) bool {
	return t.kind == 's' && (t.v == "vitest" || t.v == "@playwright/test" || t.v == "playwright/test")
}
func testFile(f string) bool {
	if !fs.ValidPath(f) || excludedTree(f) {
		return false
	}
	if strings.HasSuffix(f, "_test.go") {
		for _, part := range strings.Split(f, "/") {
			if ignoredGoPart(part) {
				return false
			}
		}
		return true
	}
	return strings.HasPrefix(f, "web/src/") && strings.HasSuffix(f, ".test.ts") || strings.HasPrefix(f, "e2e/") && strings.HasSuffix(f, ".spec.ts")
}

// go.mod and the frontend runners place outputs under these project-relative
// roots. An unrelated nested directory named bin or dist can contain real tests.
func excludedTree(p string) bool {
	for _, root := range []string{"bin", "web/dist", "e2e/test-results", "e2e/playwright-report"} {
		if p == root || strings.HasPrefix(p, root+"/") {
			return true
		}
	}
	for _, part := range strings.Split(p, "/") {
		if part == ".git" || part == "node_modules" {
			return true
		}
	}
	return false
}
func ignoredGoPart(name string) bool {
	return name == "testdata" || name == "vendor" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")
}
func rootModuleFile(f string, files map[string]string) bool {
	for dir := path.Dir(f); dir != "."; dir = path.Dir(dir) {
		if _, nested := files[path.Join(dir, "go.mod")]; nested {
			return false
		}
	}
	return true
}
func activeGoSource(f, src string) (bool, error) {
	ctx := build.Default
	ctx.OpenFile = func(string) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(src)), nil }
	for _, tags := range [][]string{nil, {"race"}, {"integration"}} {
		ctx.BuildTags = tags
		ok, err := ctx.MatchFile(".", path.Base(f))
		if ok || err != nil {
			return ok, err
		}
	}
	return false, nil
}
func Missing(source string, files map[string]string) ([]string, error) {
	out, _, err := missingThrough(source, files, "")
	return out, err
}

// The default is the strict whole-plan check. An explicit boundary uses
// document order (not a lexical or numeric comparison of mixed slice labels).
func missingThrough(source string, files map[string]string, through string) ([]string, int, error) {
	criteria, e := Criteria(source)
	if e != nil {
		return nil, 0, e
	}
	later := 0
	if through != "" {
		last := 0
		prefix := "S" + strings.ToUpper(through) + "."
		for i, c := range criteria {
			if strings.HasPrefix(c.ID, prefix) {
				last = i + 1
			}
		}
		if last == 0 {
			return nil, 0, fmt.Errorf("unknown slice %q", through)
		}
		for _, c := range criteria[last:] {
			if !c.Exempt {
				later++
			}
		}
		criteria = criteria[:last]
	}
	seen := map[string]bool{}
	names := make([]string, 0, len(files))
	for f := range files {
		if testFile(f) {
			names = append(names, f)
		}
	}
	sort.Strings(names)
	for _, f := range names {
		if strings.HasSuffix(f, ".go") {
			if !rootModuleFile(f, files) {
				continue
			}
			ok, err := activeGoSource(f, files[f])
			if err != nil {
				return nil, 0, err
			}
			if !ok {
				continue
			}
			if e := goNames(f, files[f], seen); e != nil {
				return nil, 0, e
			}
		} else {
			jsNames(files[f], seen)
		}
	}
	var missing []string
	for _, c := range criteria {
		if !c.Exempt && !seen[c.ID] {
			missing = append(missing, c.ID)
		}
	}
	return missing, later, nil
}
