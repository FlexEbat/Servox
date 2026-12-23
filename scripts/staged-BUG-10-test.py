"""BUG-10: formatting a staged Go change must never give npm the working dependencies."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
def main():
    with tempfile.TemporaryDirectory(prefix="servox-staged-regression-") as directory:
        root = Path(directory)
        def put(name, value, executable=False):
            p = root / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(value)
            if executable:
                p.chmod(0o700)
            return p
        env = dict(os.environ, NPM_CONFIG_OFFLINE="true", NPM_CONFIG_AUDIT="false",
                   NPM_CONFIG_FUND="false", NPM_CONFIG_CACHE=str(root / "npm-cache"))
        def run(*cmd):
            return subprocess.run(cmd, cwd=root, env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout
        run("git", "init", "-q", "--template=")
        put("web/package.json", '{"name":"staged-fixture","version":"1.0.0","private":true}\n')
        put("web/package-lock.json", '{"name":"staged-fixture","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"staged-fixture","version":"1.0.0"}}}\n')
        put("Makefile", """web/node_modules/.package-lock.json: web/package.json web/package-lock.json
	npm --prefix web ci --offline --ignore-scripts --no-audit --no-fund
	mkdir -p web/node_modules && touch web/node_modules/.package-lock.json
web-build: web/node_modules/.package-lock.json
	test ! -L web/node_modules
	grep -q 'value = 2' sample.go
""")
        put("sample.go", "package fixture\n\nconst value = 1\n")
        run("git", "add", "web", "Makefile", "sample.go")
        run("git", "-c", "core.hooksPath=/dev/null", "-c", "user.name=Fixture",
            "-c", "user.email=fixture@localhost.invalid", "-c", "commit.gpgsign=false",
            "commit", "-qm", "test(hooks): create staged fixture")
        put("sample.go", "package fixture\n\nconst value = 2\n")
        run("git", "add", "sample.go")
        staged = run("git", "show", ":sample.go")
        working = put("sample.go", "package fixture\nconst unformatted=3\n")
        before = working.read_bytes()
        dependency = put("web/node_modules/existing/index.js", "working dependency sentinel\n")
        lock = put("web/node_modules/.package-lock.json", "working installation marker\n")
        os.utime(lock, (1, 1))
        put("bin/tools/golangci-lint", "#!/bin/sh\nexit 0\n", True)
        put("fixture-bin/go", "#!/bin/sh\n[ \"$1\" = run ]\n", True)
        env["PATH"] = str(root / "fixture-bin") + os.pathsep + env["PATH"]
        outcome = subprocess.run([sys.executable, str(ROOT / "scripts/staged.py")], cwd=root,
                                 env=env, capture_output=True, text=True)
        if not dependency.is_file() or dependency.read_text() != "working dependency sentinel\n" or lock.read_text() != "working installation marker\n":
            raise AssertionError("the hook modified working node_modules")
        if outcome.returncode:
            raise AssertionError(outcome.stdout + outcome.stderr)
        assert before == working.read_bytes() and staged == run("git", "show", ":sample.go")
        print("BUG-10: a clean staged Go change used private dependencies and preserved staged and unstaged bytes.")

if __name__ == "__main__":
    main()
