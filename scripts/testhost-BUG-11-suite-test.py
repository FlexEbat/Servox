"""BUG-11: tagged integration covers all packages and requires a real passing probe."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
def main():
    with tempfile.TemporaryDirectory(prefix="servox-suite-regression-") as directory:
        root = Path(directory)
        toolchain = next(line for line in (ROOT / "go.mod").read_text().splitlines() if line.startswith("toolchain "))
        language = next(line for line in (ROOT / "go.mod").read_text().splitlines() if line.startswith("go "))
        (root / "go.mod").write_text("module servox\n\n" + language + "\n" + toolchain + "\n")
        probe = root / "internal/sshx/probe_test.go"
        extra = root / "other/extra_test.go"
        for f in (probe, extra):
            f.parent.mkdir(parents=True)
        def body(name, content=""):
            return '//go:build integration\n\npackage fixture\nimport "testing"\nfunc ' + name + '(t *testing.T){' + content + '}\n'
        env = dict(os.environ, GOPROXY="off", GOWORK="off", GOFLAGS="-p=2", GOMAXPROCS="2")
        def verify(want):
            c = subprocess.run([sys.executable, str(ROOT / "scripts/testhost-suite.py")], cwd=root,
                               env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            if (c.returncode == 0) != want:
                raise AssertionError(f"expected success={want}, exit={c.returncode}\n{c.stdout}")
        probe.write_text(body("TestS0B_10Testhost"))
        extra.write_text(body("TestOtherPackage", 't.Fatal("intentional fixture failure")'))
        verify(False)
        extra.write_text(body("TestOtherPackage"))
        probe.write_text(body("TestRenamed"))
        verify(False)
        probe.write_text(body("TestS0B_10Testhost"))
        verify(True)
        print("BUG-11: a failing tagged test elsewhere and a missing named probe both reject the suite.")

if __name__ == "__main__":
    main()
