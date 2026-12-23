package main

import (
	"io"
	"io/fs"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"testing/fstest"
)

const spec = "## 14. Intro\n1. ignored\n## 15. Work\n### Slice 0A: skeleton\n**Acceptance criteria:**\n1. core\n2. review (manual)\n3. tracked\n4. pipeline\n   (CI: gate)\n**Tests:** other\n### Slice B: checks\n**Acceptance criteria:**\n1. compare\n2. not (manual) if inside the sentence\n## 16. Review\n1. ignored\n"

func TestS0B_1CriteriaAndTestNames(t *testing.T) {
	files := map[string]string{"internal/x_test.go": "package x\nimport \"testing\"\nfunc Test_s0a_1(t *testing.T){t.Run(\"SB.1: verify\",func(t *testing.T){})}", "web/src/a.test.ts": `test("s0A.3: ok",()=>{});const data='test("SB.2 not a test")';// test("SB.2 comment")`, "e2e/example.spec.ts": "// SB.2 not a test"}
	missing, e := Missing(spec, files)
	if e != nil || !reflect.DeepEqual(missing, []string{"SB.2"}) {
		t.Fatal(missing, e)
	}
	files["e2e/example.spec.ts"] = "it('sb_2: works',()=>{})"
	missing, e = Missing(spec, files)
	if e != nil || len(missing) != 0 {
		t.Fatal(missing, e)
	}
	if _, e = Missing(spec, map[string]string{"x_test.go": "not a go file"}); e == nil {
		t.Fatal("invalid Go fixture accepted")
	}
}
func TestS0B_1CriteriaSections(t *testing.T) {
	for _, s := range []string{"", "## 15. Work\n", strings.Replace(spec, "3. tracked", "4. tracked", 1), strings.Replace(spec, "### Slice B:", "### Slice 0A:", 1), strings.Replace(spec, "**Acceptance criteria:**", "No criteria here", 1)} {
		if _, e := Criteria(s); e == nil {
			t.Errorf("accepted malformed specification %q", s)
		}
	}
	src := "## 15. План\n### Срез 2: Тесты\n**Критерии приёмки:**\n1. проверить\n2. проверить (вручную)\n~~~text\n3. ignored\n~~~\n"
	c, e := Criteria(src)
	if e != nil || len(c) != 2 || c[0].ID != "S2.1" || !c[1].Exempt {
		t.Fatal(c, e)
	}
}
func TestS0B_1CriteriaCommand(t *testing.T) {
	ss := "## 15. Stages\n### Slice 1: sample\n**Acceptance criteria:**\n1. check\n"
	fs := fstest.MapFS{"linked_test.go": {Mode: fs.ModeSymlink, Data: []byte("outside.go")}, "tech.en.md": {Data: []byte(ss)}, "e2e/a.spec.ts": {Data: []byte("test('S1.1: sample',()=>{})")}, ".dev-data/sample_test.go": {Data: []byte("broken Go must not be read")}}
	if e := run(fs, nil, io.Discard); e != nil {
		t.Fatal(e)
	}
	delete(fs, "e2e/a.spec.ts")
	if e := run(fs, nil, io.Discard); e == nil || !strings.Contains(e.Error(), "S1.1") {
		t.Fatal(e)
	}
	for _, a := range [][]string{{"-spec", "absent"}, {"-unknown"}, {"positional"}} {
		if run(fs, a, io.Discard) == nil {
			t.Fatal(a)
		}
	}
}

func TestS0B_1LexicalNamesAndIgnoredHelpers(t *testing.T) {
	const all = "## 15. Plan\n### Other X: notes\n### Overview\n### Slice 7: coverage\nextra text\n**Acceptance criteria:**\n1. one\n2. two\n3. three\n4. four\n5. five\n6. six\n7. seven\n~~~code\n```\n~~~~ text\n~~~\n`xx\n"
	files := map[string]string{
		"ignored.js":          "it('S7.7',()=>{})",
		"web/src/one.test.ts": "// first line\n/* valid comment */ test('S7.1: escaped \\' title',doTest); it(\"S7.2\",doTest); /* unterminated test('S7.7')",
		"e2e/two.spec.ts":     "// ignore\nconst sample$23 = \x27test(\"S7.7\")\x27; it(`s7_3: dynamic ${sample$23}`,go); const other='unterminated",
		"x_test.go":           "package x\nimport \"testing\"\nconst c=1\ntype holder int\nfunc (h holder) TestS7_7(){}\nfunc helper(){t.Run(\"S7.7\", fn)}\nfunc Tests7_7(){}\nfunc TestMain(){}\nfunc TestS7_4(t *testing.T){ f(); f(\"S7.7\"); t.Other(\"S7.7\");t.Run(i,fn);t.Run(123,fn);t.Run(\"S7.5\",fn) }\nfunc FuzzS7_6(f *testing.F){}\nfunc TestExternal()",
	}
	missing, err := Missing(all, files)
	if err != nil || !reflect.DeepEqual(missing, []string{"S7.7"}) {
		t.Fatal(missing, err)
	}
	if _, err := Missing("wrong section", nil); err == nil {
		t.Fatal("bad specification accepted")
	}
}

func TestS0B_1AllLegalSliceLabels(t *testing.T) {
	src := "## 15. Plan\n### Slice AC9: grouped checks\n**Acceptance criteria:**\n1. one\n### Slice 10AX: followup\n**Acceptance criteria:**\n1. two\n"
	missing, err := Missing(src, map[string]string{"x_test.go": "package x\nimport \"testing\"\nfunc TestSAC9_1(t *testing.T){}", "e2e/x.spec.ts": "test('S10AX.1: checks',fn)"})
	if err != nil || len(missing) != 0 {
		t.Fatal(missing, err)
	}
	missing, err = Missing(src, map[string]string{"e2e/x.spec.ts": "test('wordsAC9.1 is not an identifier',fn)"})
	if err != nil || !reflect.DeepEqual(missing, []string{"SAC9.1", "S10AX.1"}) {
		t.Fatal(missing, err)
	}
}

func TestS0B_1JavascriptPatternTokens(t *testing.T) {
	t.Run("BUG-8 regular expression boundaries and ordinary division", func(t *testing.T) {
		for _, raw := range []string{"/example/", "/example/gi", `/[a/]\/z/d`} {
			if actual := jsTokens(raw); !reflect.DeepEqual(actual, []tok{{'r', ""}}) {
				t.Errorf("pattern and flags must be one token: %q = %#v", raw, actual)
			}
		}
		for _, raw := range []string{"0/2", "9/2", "(1)/2", "value()/2", "[1]/2", "'a'/2", "x/2"} {
			tokens := jsTokens(raw)
			if !reflect.DeepEqual(tokens[len(tokens)-2:], []tok{{'p', "/"}, {'p', "2"}}) {
				t.Errorf("division must remain an operator: %q = %#v", raw, tokens)
			}
		}
	})
}

func TestS0B_1RegistrationRegressions(t *testing.T) {
	const ss = "## 15. Plan\n### Slice 0B: checks\n**Acceptance criteria:**\n1. one\n"
	t.Run("BUG-8 recognize test registrations instead of lookalike methods", func(t *testing.T) {
		for _, tc := range []struct {
			name, file, code string
			want             bool
		}{
			{"regexp method", "web/src/a.test.ts", `import {test} from "vitest"; test("other",()=>{ /x/.test("S0B.1"); });`, false},
			{"object test method", "web/src/a.test.ts", `client.test("S0B.1",()=>{}); client.test.each([1])("S0B.1",()=>{});`, false},
			{"genuine each", "web/src/a.test.ts", `import {test} from "vitest"; test.each([[one(1)],[2]])("S0B.1: case %i",()=>{});`, true},
			{"tagged each", "web/src/a.test.ts", "it.each`a | b`('s0b_1: table', callback)", true},
			{"custom Run", "a_test.go", `package p; import "testing"; type worker struct{};func(worker) Run(s string){};func TestOther(t *testing.T){ var w worker;w.Run("S0B.1") }`, false},
			{"shadowed t", "a_test.go", `package p;import "testing";type worker struct{};func(worker) Run(string,func(*testing.T)){};func TestOther(t *testing.T){{t:=worker{};t.Run("S0B.1",func(*testing.T){})}}`, false},
			{"testing receiver", "a_test.go", `package p;import tt "testing";func TestOther(parent *tt.T){child:=parent;child.Run("s0b_1",func(t *tt.T){})}`, true},
			{"nested testing receiver", "a_test.go", `package p;import "testing";func TestOther(t *testing.T){t.Run("outer",func(next *testing.T){next.Run("S0B.1",func(*testing.T){})})}`, true},
			{"namespace and modifiers", "web/src/a.test.ts", `import * as vt from "vitest";vt.test.concurrent.for([1])("S0B.1: case",fn)`, true},
			{"named aliases", "web/src/a.test.ts", `import { expect, test as register, it as scenario } from "vitest";scenario.sequential("S0B.1",fn)`, true},
			{"regexp body is data", "web/src/a.test.ts", `import {test} from "vitest";const pattern=/test("S0B.1",something)/;test("other subject",()=>{expect(pattern).toBeDefined()})`, false},
			{"regexp first token", "web/src/a.test.ts", `/test("S0B.1",fn)/gi.test("data");`, false},
			{"regexp classes and escapes", "web/src/a.test.ts", `const pat=/[a/b]\/[x/]test("S0B.1",fn)/g;`, false},
			{"regexp after return", "web/src/a.test.ts", `function pattern(){return /test("S0B.1",fn)/;}`, false},
			{"regexp after control condition", "web/src/a.test.ts", `if (canRun(value())) /test("S0B.1",fn)/.exec("other")`, false},
			{"regexp after block", "web/src/a.test.ts", `if (ready) {} /test("S0B.1",fn)/.exec("other")`, false},
			{"division is not a regexp", "web/src/a.test.ts", `const fraction=(2+4)/3, ratio=fraction/2, token="str"/3;test("S0B.1",fn); const end=/b/;`, true},
			{"malformed regexp stops at newline", "web/src/a.test.ts", "const broken=/unfinished\nit('S0B.1',fn);", true},
			{"unclosed regexp", "web/src/a.test.ts", `const half=/unterminated`, false},
			{"unmatched closing paren", "web/src/a.test.ts", `); )/2;test("S0B.1",fn)`, true},
			{"regexp Unicode line boundary", "web/src/a.test.ts", "const broken=/unclosed\u2028it('S0B.1',fn);", true},
			{"foreign named binding", "web/src/a.test.ts", `import {test} from "other";test("S0B.1",fn)`, false},
			{"foreign namespace", "web/src/a.test.ts", `import * as other from "unrelated";other.test("S0B.1",fn)`, false},
			{"locally defined test", "web/src/a.test.ts", `function test(s,x){};test("S0B.1",fn)`, false},
			{"nested namespace lookalike", "web/src/a.test.ts", `import * as vt from "vitest";client.vt.test("S0B.1",fn)`, false},
			{"side effect import", "web/src/a.test.ts", `import "other";test("S0B.1",fn)`, true},
			{"incomplete imports", "web/src/a.test.ts", `import { something`, false},
			{"incomplete table", "web/src/a.test.ts", `it.each`, false},
			{"not a table call", "web/src/a.test.ts", `const callback = it.each; callback("S0B.1",fn)`, false},
			{"quoted table parentheses", "web/src/a.test.ts", `it.each([")", make("((")])("S0B.1",fn)`, true},
			{"skipped case", "web/src/a.test.ts", `test.skip("S0B.1",fn);test.todo("S0B.1")`, false},
			{"unrelated import and method expression", "a_test.go", `package p;import ("testing";"fmt");func TestOther(t *testing.T){fmt.Println("other");(*testing.T).Run(t,"S0B.1",func(*testing.T){})}`, true},
			{"wrong Run arity", "a_test.go", `package p;import "testing";func TestOther(t *testing.T){t.Run("S0B.1")}`, false},
			{"fuzz callback", "a_test.go", `package p;import "testing";func FuzzOther(f *testing.F){f.Fuzz(func(t *testing.T, data string){t.Run("S0B.1",func(*testing.T){})})}`, true},
			{"duplicate Go declarations fail closed", "a_test.go", `package p;import "testing";func TestSame(t *testing.T){};func TestSame(other *testing.T){other.Run("S0B.1",func(*testing.T){})}`, false},
			{"wrong signature", "a_test.go", `package p;func TestS0B_1(){}`, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				files := fstest.MapFS{"tech.en.md": {Data: []byte(ss)}, tc.file: {Data: []byte(tc.code)}}
				err := run(files, nil, io.Discard)
				if (err == nil) != tc.want {
					t.Fatalf("registered=%t; checker returned %v", tc.want, err)
				}
			})
		}
	})
	t.Run("BUG-14 match static title prefixes and proven Playwright fixtures", func(t *testing.T) {
		for _, tc := range []struct {
			name, src string
			want      bool
		}{
			{"concatenated prefix", `import {test} from "@playwright/test";const stage="real";test("S0B.1: stage "+stage, async()=>{});`, true},
			{"grouped prefix", `import {it} from "vitest";it(("S0B."+"1: stage ")+label(),fn)`, true},
			{"template prefix", "import {it} from 'vitest';it(`S0B.1: row ${row.id}`,fn)", true},
			{"dynamic id fragment", `test("S0B.1"+n,fn)`, false},
			{"conditional is not a guaranteed title", `test("S0B.1: "+stage ? "ordinary" : "another",fn)`, false},
			{"arbitrary string transformation", `test("S0B.1".slice(20),fn)`, false},
			{"known runner extend", `import {test as base} from "@playwright/test";const test=base.extend({});test("S0B.1: fixture",fn);`, true},
			{"typed runner extend", `import * as pw from "@playwright/test";const one=pw.test.extend<{stage: string}>({stage:"first"});const two=one.extend({});two("S0B.1: fixture",fn)`, true},
			{"unknown runner extend", `import {test as base} from "other";const test=base.extend({});test("S0B.1",fn)`, false},
			{"foreign object fixture", `import {test as base} from "@playwright/test";const test=other.base.extend({});test("S0B.1",fn)`, false},
			{"static template", "test(`S0B.1: fixed`,fn)", true},
			{"numeric group", `test(123,fn)`, false},
			{"dynamic then static", `test(stage+"S0B.1",fn)`, false},
			{"subtraction", `test("S0B.1: "+stage-1,fn)`, false},
			{"malformed additive", `test("S0B.1"+,fn)`, false},
			{"missing callback", `test("S0B.1")`, false},
			{"broken delimiter", `test(["S0B.1"),fn)`, false},
			{"incomplete table call", `it.each([1,2]`, false},
			{"missing fixture arguments", `import {test as base} from "vitest";const test=base.extend();test("S0B.1",fn)`, false},
			{"unclosed fixture type", `import {test as base} from "vitest";const test=base.extend<Missing;test("S0B.1",fn)`, false},
			{"nested fixture type", `import {test as base} from "@playwright/test";const check=base.extend<Record<string, Some<Inner>>>({});check("S0B.1",fn)`, true},
			{"namespace inside block stays local", `import {test as base} from "@playwright/test";function helper(){const check=base.extend({});}check("S0B.1",fn)`, false},
			{"parameter default references runner only", `import {test} from "vitest";function example(other=test){test("S0B.1",fn)}`, true},
			{"destructured alias is not imported binding", `import {test} from "vitest";test.describe("group",({test: display})=>{test("S0B.1",fn)})`, true},
			{"destructured runner shadow", `import {test as base} from "vitest";function hidden({nested:[base]},...remaining){const test=base.extend({});test("S0B.1",fn)}`, false},
			{"invalid parameter does not invent a runner", `function unfinished(123){unrelated("S0B.1",fn)}`, false},
			{"empty parameter slots", `function invalid([, base]){const test=base.extend({});test("S0B.1",fn)}`, false},
			{"regular parameter shadows test", `import {test} from "vitest";function other(test){test("S0B.1",fn)}`, false},
			{"arrow parameter shadows base", `import {test as base} from "vitest";const helper=(base)=>{const test=base.extend({});test("S0B.1",fn)}`, false},
			{"bare arrow shadows base", `import {test as base} from "vitest";const helper=base=>{const test=base.extend({});test("S0B.1",fn)}`, false},
			{"nested fake in a test body", `test("ordinary",()=>{test("S0B.1",fn)})`, false},
			{"real nested suite", `import {test} from "@playwright/test";test.describe("group",()=>{test("S0B.1",fn)})`, true},
			{"missing callback after comma", `test("S0B.1",)`, false},
			{"trusted alias does not introduce global test", `import {test as base} from "@playwright/test";{const test=base.extend({});}test("S0B.1",fn)`, false},
			{"automatic semicolon insertion", "import {test as base} from '@playwright/test';const local=base.extend({})\nlocal('S0B.1',fn)", true},
			{"plain trusted alias", `import {test as base} from "@playwright/test";const trusted=base;trusted("S0B.1",fn)`, true},
			{"non-runner expression", `import {test as base} from "@playwright/test";const test=base.extend({}) instanceof Function;test("S0B.1",fn)`, false},
			{"incomplete arrow", `const x = base =>`, false},
			{"incomplete registration", `test("S0B.1",fn`, false},
			{"conditional binding", `import {test as base} from "@playwright/test";const test=base.extend({})&&other;test("S0B.1",fn)`, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				files := fstest.MapFS{"tech.en.md": {Data: []byte(ss)}, "e2e/example.spec.ts": {Data: []byte(tc.src)}}
				err := run(files, nil, io.Discard)
				if (err == nil) != tc.want {
					t.Fatalf("registered=%t; checker returned %v", tc.want, err)
				}
			})
		}
	})
	t.Run("BUG-14 ignore Go fixtures and hidden source names", func(t *testing.T) {
		const fake = "package fixture;import \"testing\";func TestS0B_1Unregistered(t *testing.T) {}"
		for _, path := range []string{"testdata/hidden_test.go", "internal/testdata/more/a_test.go", "_archive/a_test.go", "internal/_archive/a_test.go", "internal/.cache/a_test.go", "internal/_fake_test.go", "internal/.fake_test.go", "bin/generated_test.go", "web/node_modules/example/fixture_test.go", "web/dist/generated_test.go", "e2e/node_modules/fixture_test.go", "vendor/example/fixture_test.go", "e2e/test-results/sample_test.go", "e2e/playwright-report/fixture_test.go"} {
			t.Run(path, func(t *testing.T) {
				files := fstest.MapFS{"tech.en.md": {Data: []byte(ss)}, path: {Data: []byte(fake)}}
				if err := run(files, nil, io.Discard); err == nil || !strings.Contains(err.Error(), "S0B.1") {
					t.Fatalf("ignored by Go: %s: %v", path, err)
				}
				missing, err := Missing(ss, map[string]string{path: fake})
				if err != nil || !reflect.DeepEqual(missing, []string{"S0B.1"}) {
					t.Fatalf("pure discovery: %s: %v %v", path, missing, err)
				}
			})
		}
		const ts = "test('S0B.1: runnable suite',fn)"
		for file, want := range map[string]bool{"e2e/node_modules/vendor/sample.spec.ts": false, "web/src/node_modules/example.test.ts": false, "e2e/testdata/valid.spec.ts": true, "e2e/_fixtures/valid.spec.ts": true, "e2e/_suite.spec.ts": true, "e2e/.scenarios/actual.spec.ts": true, "e2e/helpers/bin/actual.spec.ts": true, "web/src/ordinary/dist/example.test.ts": true, "e2e/.git/sample.spec.ts": false} {
			missing, err := Missing(ss, map[string]string{file: ts})
			if err != nil || (len(missing) == 0) != want {
				t.Fatalf("unexpected pure frontend discovery: %s: %v %v", file, missing, err)
			}
			err = run(fstest.MapFS{"tech.en.md": {Data: []byte(ss)}, file: {Data: []byte(ts)}}, nil, io.Discard)
			if (err == nil) != want {
				t.Fatalf("unexpected frontend CLI discovery: %s: %v", file, err)
			}
		}
		for _, file := range []string{"internal/real_test.go", "ordinary/bin/real_test.go", "ordinary/coverage/real_test.go", "ordinary/dist/real_test.go", "binary/real_test.go"} {
			files := fstest.MapFS{"tech.en.md": {Data: []byte(ss)}, file: {Data: []byte(fake)}}
			if err := run(files, nil, io.Discard); err != nil {
				t.Fatal(err)
			}
			if m, err := Missing(ss, map[string]string{file: fake}); err != nil || len(m) != 0 {
				t.Fatal(file, m, err)
			}
		}
	})
	t.Run("BUG-14 match module boundaries and the verified Go build variants", func(t *testing.T) {
		foreign := "plan9"
		if runtime.GOOS == "plan9" {
			foreign = "windows"
		}
		src := "package fixture;import \"testing\";func TestS0B_1Works(t *testing.T){}"
		for _, tc := range []struct {
			name, file, header string
			want               bool
		}{
			{"default", "x_test.go", "//go:build !integration\n\n", true},
			{"race suite", "x_test.go", "//go:build race\n\n", true},
			{"untested combination", "x_test.go", "//go:build race && integration\n\n", false},
			{"integration", "x_test.go", "//go:build integration\n\n", true},
			{"unselected tags", "x_test.go", "//go:build servox_unconfigured_tag\n\n", false},
			{"foreign platform", "x_" + foreign + "_test.go", "", false},
			{"bad constraint", "x_test.go", "//go:build a &&\n\n", false},
			{"invalid paths", "../x_test.go", "", false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				m, e := Missing(ss, map[string]string{tc.file: tc.header + src})
				if (e == nil && len(m) == 0) != tc.want {
					t.Fatalf("%v %v", m, e)
				}
			})
		}
		nested := map[string]string{"sub/go.mod": "module detached", "sub/inner/x_test.go": src}
		m, e := Missing(ss, nested)
		if e != nil || !reflect.DeepEqual(m, []string{"S0B.1"}) {
			t.Fatal(m, e)
		}
		files := fstest.MapFS{"tech.en.md": {Data: []byte(ss)}, "sub/go.mod": {Data: []byte("module detached")}, "sub/x_test.go": {Data: []byte(src)}, "e2e/nested/go.mod": {Data: []byte("module alsoDetached")}, "e2e/nested/x_test.go": {Data: []byte(src)}}
		if e := run(files, nil, io.Discard); e == nil || !strings.Contains(e.Error(), "S0B.1") {
			t.Fatal(e)
		}
		directoryOnly := fstest.MapFS{"tech.en.md": {Data: []byte(ss)}, "sub/go.mod/marker": {}, "sub/visible_test.go": {Data: []byte(src)}}
		if e := run(directoryOnly, nil, io.Discard); e != nil {
			t.Fatal(e)
		}
		files["e2e/nested/real.spec.ts"] = &fstest.MapFile{Data: []byte("test('S0B.1: actual Playwright route',fn)")}
		if e := run(files, nil, io.Discard); e != nil {
			t.Fatal(e)
		}
	})
	t.Run("BUG-9 match the actual Playwright file discovery", func(t *testing.T) {
		fs := fstest.MapFS{"tech.en.md": {Data: []byte(ss)}, "e2e/example.test.ts": {Data: []byte(`test("S0B.1",()=>{})`)}}
		if run(fs, nil, io.Discard) == nil {
			t.Fatal("uncollected e2e file satisfied criterion")
		}
		fs["e2e/example.spec.ts"] = fs["e2e/example.test.ts"]
		if e := run(fs, nil, io.Discard); e != nil {
			t.Fatal(e)
		}
	})
}

func TestS0B_1ExplicitStageDoesNotChangeFullTrace(t *testing.T) {
	const plan = "## 15. Plan\n### Slice 0A: First\nAcceptance criteria\n1. A\n### Slice 0B: Second\nAcceptance criteria\n1. B\n### Slice 1: Future\nAcceptance criteria\n1. next\n2. manual (manual)\n3. ci (CI: next)\n"
	const real = "import {test} from 'vitest'; test('S0A.1: original', () => {});test('S0B.1: second', () => {});"
	files := fstest.MapFS{"tech.en.md": {Data: []byte(plan)}, "web/src/stage.test.ts": {Data: []byte(real)}}
	var out strings.Builder
	if err := run(files, []string{"-through", "0b"}, &out); err != nil || !strings.Contains(out.String(), "Through slice 0B") || !strings.Contains(out.String(), "1 later required") {
		t.Fatalf("stage %q: %v", out.String(), err)
	}
	if err := run(files, nil, io.Discard); err == nil || !strings.Contains(err.Error(), "S1.1") {
		t.Fatalf("full plan: %v", err)
	}
	if err := run(files, []string{"-through", "missing"}, io.Discard); err == nil {
		t.Fatal("unknown stage accepted")
	}
	files["web/src/stage.test.ts"] = &fstest.MapFile{Data: []byte("test('S0B.1: only current',fn)")}
	if err := run(files, []string{"-through", "0B"}, io.Discard); err == nil || !strings.Contains(err.Error(), "S0A.1") {
		t.Fatalf("previous stage not enforced: %v", err)
	}
}
