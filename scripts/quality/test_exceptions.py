import json
from pathlib import Path
import subprocess
import unittest
import tempfile

from exceptions import MARK, ROOT, audit_go, audit_js, go_lines, marked, require
from pure import stage


class BUG13CoverageExceptions(unittest.TestCase):
    def test_staged_pure_measurements_include_host_inspection_dependency(self):
        """BUG-47: The private pure-measurement copy includes the new Go dependency."""
        with tempfile.TemporaryDirectory() as work:
            snapshot = Path(work)
            stage(snapshot)
            for name in ("hostkey.go", "hostkey_test.go"):
                relative = Path("internal/sshx") / name
                with self.subTest("BUG-47: exact public Go source", file=name):
                    self.assertEqual((snapshot / relative).read_bytes(),
                                     (ROOT / relative).read_bytes())
            self.assertFalse((snapshot / ".dev-data").exists())
            self.assertFalse((snapshot / "bin").exists())

    def test_one_reason_is_not_a_file_or_block_exemption(self):
        """BUG-13: A reason cannot exempt a whole block or file."""
        text = f"return a // {MARK} A fresh embedded file cannot fail here.\nreturn b\n"
        comments = [{"Line":1,"Text":"// "+MARK+" A fresh embedded file cannot fail here."}]
        self.assertEqual(list(require("sample", {1,2}, marked(comments,text))),[
            f"sample:2: uncovered executable line without {MARK} and a reason"
        ])

    def test_invalid_and_masking_comments_do_not_count(self):
        """BUG-13: A placeholder or masking directive must fail closed."""
        for text in ["return a // "+MARK, "return a // "+MARK+" TBD",
                     "// "+MARK+" the following function is excluded",
                     "return a // coverage-ignore",
                     "return a /* v8 ignore next */", "return a /* istanbul ignore file */"]:
            start=min((i for i in [text.find("//"),text.find("/*")] if i>=0),default=0)
            with self.subTest(text=text), self.assertRaises(ValueError):
                marked([{"Line":1,"Text":text[start:]}],text)

    def test_innermost_native_block_controls_each_executable_line(self):
        """BUG-13: A missed sub-block is not hidden by its parent."""
        inside=((2,3),(4,5))
        blocks={((1,1),(7,1)):(2,1),inside:(2,0),((5,1),(6,2)):(0,0)}
        self.assertEqual(go_lines(blocks,[[1,2],[2,4],[3,7],[5,1]]),({1,2,3},{2,3}))
        with self.assertRaises(ValueError):
            go_lines({inside:(1,0)},[[7,7]])

    def test_typescript_template_text_is_not_a_marker(self):
        """BUG-13: Template contents are not comment annotations."""
        source=(
            'const fake = `line\n// '+MARK+' this is data not an exception\n`;\n'
            'export const what = 1; // '+MARK+' only this statement is annotated.\n'
        )
        comments=json.loads(subprocess.check_output(
            ["node",str(Path(ROOT)/"scripts/quality/js-comments.mjs")],input=source,text=True
        ))
        self.assertEqual(set(marked(comments,source)),{4})

    def test_native_typescript_lint_preserves_storage_policy(self):
        """BUG-41: The native syntax parser must enforce the same storage rules."""
        command = [str(ROOT/"web/node_modules/.bin/eslint"), "--stdin",
                   "--stdin-filename", "src/fixture.ts", "--format", "json"]
        for key, status in (("servox.theme", 0), ("fixture.other", 1)):
            with self.subTest(key=key):
                run = subprocess.run(command, cwd=ROOT/"web", capture_output=True,
                                     input=f'localStorage.getItem("{key}");', text=True)
                self.assertEqual(run.returncode, status)
                result = json.loads(run.stdout)[0]
                self.assertEqual(result["fatalErrorCount"], 0)
                rules = [m["ruleId"] for m in result["messages"]]
                self.assertEqual(rules, [] if status == 0 else ["servox/safe"])

    def test_native_svelte_checks_component_script_and_markup(self):
        """BUG-42: A successful check must actually type-check Svelte components."""
        web = ROOT / "web"
        # Put the isolated project below web so it resolves precisely the locked
        # type checker and mapper without installing or fetching anything.
        with tempfile.TemporaryDirectory(dir=web, prefix="svelte-probe-") as work:
            project = Path(work)
            config = project / "tsconfig.json"
            config.write_bytes((web / "tsconfig.json").read_bytes())
            source = project / "src"
            source.mkdir()
            component = source / "Probe.svelte"
            command = [str(web / "node_modules/.bin/svelte-check"), "--workspace", work,
                       "--tsconfig", str(config), "--fail-on-warnings", "--output", "machine-verbose"]
            for value, method, code in [('"ok"', "toUpperCase()", None),
                                        ("7", "toUpperCase()", 2322),
                                        ('"ok"', "missingCatalogMember()", 2339)]:
                with self.subTest(value=value, method=method):
                    component.write_text(f'<script lang="ts">const value: string = {value};</script>'
                                         f'<p>{{value.{method}}}</p>\n')
                    run = subprocess.run(command, cwd=project, capture_output=True,
                                         text=True, timeout=90)
                    self.assertEqual(run.returncode, 0 if code is None else 1)
                    rows = [json.loads(payload) for line in run.stdout.splitlines()
                            if (payload := line.partition(" ")[2]).startswith("{")]
                    errors = [d for d in rows if d.get("type") == "ERROR"]
                    if code is None:
                        self.assertEqual(errors, [])
                    else:
                        self.assertTrue(any(Path(d.get("filename", "")).name == component.name
                                            and str(d.get("code")) == str(code) for d in errors),
                                        "expected a TypeScript diagnostic in the authored component")

    def test_raw_go_counter_and_exact_source_marker(self):
        """BUG-13: Go raw counters are never modified by a source marker."""
        with tempfile.TemporaryDirectory() as work:
            root=Path(work); src=root/"small.go"; raw=root/"check.out"
            raw.write_text("mode: atomic\nservox/small.go:2.14,4.2 1 0\nservox/small.go:5.14,18.2 12 1\n")
            original=raw.read_bytes()
            src.write_text("package small\nfunc F() int {\n return 1\n}\nfunc G() int {\n n:=0\n"+" n++\n"*10+" return n\n}\n")
            count, errors=audit_go(raw,root)
            self.assertEqual(count,1)
            self.assertEqual(len(errors),1)
            self.assertIn("small.go:3:",errors[0])
            src.write_text(src.read_text().replace("return 1","return 1 // "+MARK+" A fixture-only environmental condition is unavailable."))
            self.assertEqual(audit_go(raw,root),(1,[]))
            self.assertEqual(raw.read_bytes(),original)

    def test_raw_v8_statement_and_inventory(self):
        """BUG-13: V8 misses and missing production files cannot disappear."""
        with tempfile.TemporaryDirectory() as work:
            root=Path(work); src=root/"web/src/component.ts"; src.parent.mkdir(parents=True)
            src.write_text("export const value = 1;\n")
            raw=root/"coverage.json"
            raw.write_text(json.dumps({str(src):{"path":str(src),"s":{"0":0},"statementMap":{"0":{"start":{"line":1,"column":0}}}}}))
            self.assertIn("component.ts:1:",audit_js(raw,root)[1][0])
            src.write_text(src.read_text().strip()+" // "+MARK+" A source generator supplies this platform-only case.\n")
            self.assertEqual(audit_js(raw,root),(1,[]))
            (src.parent/"unlisted.ts").write_text("export const x = 1;\n")
            with self.assertRaisesRegex(ValueError,"inventory mismatch"):
                audit_js(raw,root)
