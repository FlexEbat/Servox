"""BUG-12: CI checks every introduced commit, independently of local Git hooks."""
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
def main():
    with tempfile.TemporaryDirectory(prefix="servox-commit-range-") as directory:
        root = Path(directory)
        env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        def git(*args):
            return subprocess.check_output(["git", "-c", "core.hooksPath=" + os.devnull, "-c", "commit.gpgsign=false",
                "-c", "user.name=Range Fixture", "-c", "user.email=fixture@localhost.invalid", *args], cwd=root, env=env, text=True).strip()
        def add(subject):
            git("commit", "--allow-empty", "-qm", subject)
            return git("rev-parse", "HEAD")
        def verify(base, head, passed):
            c = subprocess.run(["sh", str(ROOT / "scripts/check-commit-range.sh"), base, head], cwd=root, env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            if (c.returncode == 0) != passed:
                raise AssertionError(f"wanted success={passed}, saw {c.returncode}: {c.stdout}")
        git("init", "--template=", "-q")
        old_bad = add("old bad message")
        base = add("test(hooks): verify range")
        good = add("Merge branch 'fixture'")
        head = add('Revert "fix(web): handle state"')
        verify(base, head, True)
        bad = add("bad PR commit")
        after = add("chore(ci): check every subject")
        verify(base, after, False)
        verify(bad, after, True)
        verify(old_bad, good, True)
        verify("0" * len(head), after, False)
        verify("--all", head, False)
        verify("f" * len(head), head, False)
        print("BUG-12: checked an entire PR/push range, including intermediate bad commits and initial push.")

if __name__ == "__main__":
    main()
