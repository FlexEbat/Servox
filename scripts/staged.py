"""Check the staged bytes without modifying, stashing or staging anyone's edits."""
from pathlib import Path
import os
import subprocess
import tempfile


def cmd(*args, cwd=None, capture=False, **kwargs):
    return subprocess.run(args, cwd=cwd, check=True, stdout=subprocess.PIPE if capture else None, **kwargs)


def main():
    root = Path(os.fsdecode(cmd("git", "rev-parse", "--show-toplevel", capture=True).stdout.strip()))
    os.chdir(root)
    names = [Path(os.fsdecode(s)) for s in cmd("git", "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z", capture=True).stdout.split(b"\0") if s]
    if not names:
        return
    go = [f for f in names if f.suffix == ".go"]
    web = [f for f in names if f.parts[0] in ("web", "e2e") and f.suffix in (".svelte", ".ts", ".js", ".css", ".html", ".json")]
    config = any(f.as_posix() in ("go.mod","go.sum",".golangci.yml","web/eslint.config.js","web/vite.config.ts","web/package.json","web/package-lock.json","e2e/package.json","e2e/package-lock.json") for f in names)
    docs = [f for f in names if f.as_posix() in ("README.md", "scripts/quality/README.md")]
    if not (go or web or docs or config):
        return
    with tempfile.TemporaryDirectory(prefix="servox-index-") as directory:
        snap = Path(directory)
        cmd("git", "checkout-index", "--all", "--prefix=" + str(snap) + "/")
        # Always install the staged lockfile into a freshly checked-out, private
        # directory. npm ci actively deletes previous contents: never point it
        # at a developer's working tree (even for a Go-only change).
        if go:
            different = cmd("gofmt", "-l", *go, cwd=snap, capture=True).stdout
            if different:
                raise SystemExit("Unformatted staged Go: " + os.fsdecode(different).strip())
        webdir = snap / "web"
        deps = webdir / "node_modules"
        if webdir.is_symlink() or deps.exists() or deps.is_symlink():
            raise SystemExit("Refusing non-private staged dependency directory")
        cmd("make", "web/node_modules/.package-lock.json", cwd=snap)
        if config:
            cmd("make", "fmt", "lint", "GOLANGCI_LINT=" + str(root / "bin/tools/golangci-lint"), cwd=snap)
            return
        if docs:
            cmd(snap / "web/node_modules/.bin/prettier", "--check", "--", *docs, cwd=snap)
        if go:
            patch = snap / "staged.patch"
            patch.write_bytes(cmd("git", "diff", "--cached", "--unified=3", "--no-ext-diff", "--no-color", "--", "*.go", capture=True).stdout)
            cmd("make", "web-build", cwd=snap)
            cmd(root / "bin/tools/golangci-lint", "run", "--allow-serial-runners", "--new-from-patch", patch, cwd=snap)
            cmd("go", "run", "./scripts/lint-rules", cwd=snap)
        for folder in ("web", "e2e"):
            base = snap / folder
            formatted = [f.relative_to(folder) for f in web if f.parts[0] == folder and f.suffix != ".svelte"]
            if formatted:
                cmd(snap / "web/node_modules/.bin/prettier", "--check", "--", *formatted, cwd=base)
            modules = [f.relative_to(folder) for f in web if f.parts[0] == folder and f.suffix in (".ts",".js",".svelte")]
            if modules:
                cmd(snap / "web/node_modules/.bin/eslint", "--config", snap / "web/eslint.config.js", "--", *modules, cwd=base)
        components = [f.relative_to("web") for f in web if f.parts[0] == "web" and f.suffix == ".svelte"]
        if components:
            cmd("node", "format-components.js", *components, cwd=snap / "web")


if __name__ == "__main__":
    main()
