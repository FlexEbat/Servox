"""Compare static traceability to real Go and Playwright collection without a browser or network."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def main():
    env = dict(os.environ, GOFLAGS="-p=2", GOMAXPROCS="2", GOWORK="off", GOPROXY="off")
    with tempfile.TemporaryDirectory(prefix="servox-runner-registration-") as directory:
        project = Path(directory)
        def run(*cmd, cwd=project, status=0, stdout_only=False):
            p = subprocess.run(cmd, cwd=cwd, env=env, text=True, capture_output=True, check=False)
            if p.returncode != status:
                raise RuntimeError(f"{cmd}: {p.returncode} instead of {status}\n{p.stdout}\n{p.stderr}")
            return p.stdout if stdout_only else p.stdout + p.stderr
        def put(name, data):
            f = project / name
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(data)
        directives = (ROOT / "go.mod").read_text().splitlines()
        pin = next(s for s in directives if s.startswith("toolchain "))
        language = next(s for s in directives if s.startswith("go "))
        put("go.mod", "module fixture\n\n"+language+"\n"+pin+"\n\nignore (\n ./bin\n ./web/dist\n ./web/node_modules\n ./e2e/node_modules\n)\n")
        spec = "## 15. Plan\n### Slice 0B: sample\n**Acceptance criteria:**\n1. registered name\n"
        put("tech.en.md", spec)
        stub = 'package fixture\nimport "testing"\nfunc %s(t *testing.T){}\n'
        put("active_test.go", stub % "TestUnrelated")
        for path in ["testdata/hidden_test.go", "_snap/x_test.go", ".snap/x_test.go",
                     "_hidden_test.go", ".hidden_test.go", "submodule/hidden_test.go",
                     "bin/generated_test.go", "web/dist/generated_test.go"]:
            put(path,stub % "TestS0B_1Unregistered")
        put("submodule/go.mod", "module detached\n\n"+language+"\n")
        put("conditional_test.go", "//go:build servox_unconfigured_tag\n\n"+stub % "TestS0B_1Unregistered")
        cli = project / "criteria"
        run("go", "build", "-o", str(cli),"./scripts/check-criteria", cwd=ROOT)
        events = [json.loads(s) for s in run("go","test","-count=1","-json","./...",stdout_only=True).splitlines()]
        actual = [v.get("Test") for v in events if v.get("Action")=="run"]
        assert actual == ["TestUnrelated"], actual
        assert "1 criteria without tests: S0B.1" in run(str(cli),status=1)
        put("ordinary/bin/real_test.go", stub % "TestS0B_1Works")
        events = [json.loads(s) for s in run("go","test","-count=1","-json","./...",stdout_only=True).splitlines()]
        assert sorted(v["Test"] for v in events if v.get("Action")=="run")==["TestS0B_1Works", "TestUnrelated"]
        assert "Every required criterion" in run(str(cli))
        (project/"ordinary/bin/real_test.go").unlink()
        put("e2e/.scenarios/fixture.spec.ts", """
import { test as base, expect } from '@playwright/test';
const test = base.extend<{ label: string }>({ label: 'correct' });
for (const stage of ['one', 'two']) {
  test('S0B.1: stage ' + stage, async ({label}) => {expect(label).toBe('correct')});
}
test('S0B.2: fixture', async ({label}) => {expect(label).toBe('correct')});
""")
        (project/"e2e/node_modules").symlink_to(ROOT/"e2e/node_modules",target_is_directory=True)
        put("pw.cjs", "module.exports={testDir:'./e2e',testMatch:'**/*.spec.ts',workers:1,reporter:'json'}\n")
        put("tech.en.md",spec+"2. verified fixture\n")
        pw = ROOT/"e2e/node_modules/.bin/playwright"
        report = json.loads(run(str(pw),"test","--config",str(project/"pw.cjs"),stdout_only=True))
        titles = [s["title"] for suite in report["suites"] for s in suite.get("specs",[])]
        assert set(titles)=={"S0B.1: stage one","S0B.1: stage two","S0B.2: fixture"},titles
        assert report["stats"]["expected"]==3 and report["stats"]["unexpected"]==0
        assert "Every required criterion" in run(str(cli))
        print("BUG-14: Go ran only TestUnrelated and the checker rejected fixture-only evidence.")
        print("BUG-14: Go also ran ordinary/bin (not the generated root bin), and the checker agreed.")
        print("BUG-14: real Playwright ran 3 tests with typed extend and concatenated titles; the checker found both IDs.")


if __name__ == "__main__":
    main()
