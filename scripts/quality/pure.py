"""Check pure Go modules on private copies. Never copy a checkout or a user's data."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
REPORTS = ROOT / "bin" / "quality"
# §9: add new pure modules here as they are introduced. A missing entry is fatal.
MODULES = {
    "internal/secrets": "seal.go redact.go",
    "internal/validate": "*.go",
    "internal/audit": "chain.go",
    "internal/i18n": "*.go",
    "internal/httpapi": "safe_redirect.go",
    "scripts/check-commit-msg": "validate.go",
    "scripts/check-docs": "validate.go",
    "scripts/check-criteria": "validate.go",
}


def toolchain():
    match = re.search(r"^toolchain[ \t]+(go[0-9]+\.[0-9]+\.[0-9]+)$",
                      (ROOT / "go.mod").read_text(), re.MULTILINE)
    if match is None:
        raise ValueError("go.mod must pin an exact Go toolchain")
    return match.group(1)


def pure_files(module):
    paths = sorted(p for mask in MODULES[module].split() for p in (ROOT / module).glob(mask)
                   if not p.name.endswith("_test.go"))
    if not paths:
        raise ValueError(f"{module}: missing pure sources matching {MODULES[module]}")
    return paths


def stage(dst):
    # Source, test suites and public test fixtures only; never sqlite state, keys,
    # environment files, node_modules, a VCS checkout or the user's build outputs.
    items = [ROOT / s for s in ("go.mod", "go.sum", "web/src/i18n/ru.ts")]
    for rel in ("tech.md", "tech.ru.md"):
        if (ROOT / rel).is_file():
            items.append(ROOT / rel)
    for mod in {*MODULES, "internal/config", "internal/testutil", "internal/store", "internal/auth", "internal/sshx", "internal/netguard", "internal/netguard/inprocess", "internal/store/testdb"}:
        items.extend((ROOT / mod).glob("*.go"))
    items.extend((ROOT / "internal/store/migrations").glob("*.sql"))
    for src in items:
        if src.is_dir():
            continue
        if not src.is_file() or src.is_symlink() or src.resolve() != src:
            raise ValueError(f"refusing non-source input {src}")
        dest = dst / src.relative_to(ROOT)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dest)


def mutation(tmp, names, env):
    bad = []
    for module in names:
        sources = set(pure_files(module))
        report = REPORTS / (module.replace("/", "-") + "-mutation.json")
        # From the package itself gremlins only mutates that subtree. Source
        # exclusions distinguish handlers/CLI wrappers from the pure unit.
        cmd = [str(ROOT / "bin/tools/gremlins"), "unleash", "--workers", "2",
               "--test-cpu", "1", "--threshold-efficacy", "80",
               "--output-statuses", "lct", "--output", str(tmp / "result.json")]
        for f in sorted((ROOT / module).glob("*.go")):
            if f not in sources and not f.name.endswith("_test.go"):
                cmd.extend(["--exclude-files", re.escape(f.name) + "$"])
        (tmp / "result.json").unlink(missing_ok=True)
        report.unlink(missing_ok=True)
        print(f"mutation: {module}", flush=True)
        status = subprocess.run(cmd, cwd=tmp / module, env=env, check=False)
        out = tmp / "result.json"
        if out.is_file():
            data = json.loads(out.read_text())
            shutil.copyfile(out, report)
            if data["mutants_killed"] + data["mutants_lived"] > 0 and not status.returncode:
                continue
        bad.append(module)
    if bad:
        raise SystemExit("Failed mutation measurement: " + ", ".join(bad))


def coverage(tmp, names, env):
    probe = tmp / "branch-probe"
    subprocess.run(["go", "build", "-o", str(probe), "./scripts/quality/branchprobe"],
                   cwd=ROOT, env=env, check=True)
    files = [p.relative_to(ROOT) for m in names for p in pure_files(m)]
    for f in files:
        subprocess.run([str(probe), str(tmp / f)], cwd=tmp, env=env, check=True)
    profile = REPORTS / "pure.cover"
    subprocess.run(["go", "test", "-covermode=atomic", "-coverprofile=" + str(profile),
                    *("./" + m for m in names)], cwd=tmp, env=env, check=True)
    # Go counts statements in basic blocks. Instrumentation makes each function
    # entry and each branch outcome an explicit statement in the staged source.
    tracked = {str(f) for f in files}
    counts = {}
    misses = []
    for row in profile.read_text().splitlines()[1:]:
        span, stmts, count = row.split()
        name, pos = span.split(":", 1)
        name = name.removeprefix("servox/")
        if name not in tracked or int(stmts) == 0:
            continue
        counts[name] = counts.get(name, 0) + int(stmts)
        if int(count) == 0:
            misses.append(f"{name}:{pos}")
    # Go data-only source files have no executable blocks. Each selected
    # package must report executable code; an empty/incorrect scope cannot pass.
    for module in names:
        if not any(k.startswith(module + "/") for k in counts):
            misses.append(f"{module}: no executable blocks in pure sources")
    print(f"Pure Go: {sum(counts.values())} instrumented statements, "
          f"{len(misses)} missed blocks. The profile uses STAGED line numbers.")
    if misses:
        # Keep only instrumented public source, so missed positions are reproducible.
        for f in files:
            dest = REPORTS / "instrumented" / f
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(tmp / f, dest)
        raise SystemExit("\n".join(misses))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("task", choices=("coverage", "mutation"))
    parser.add_argument("modules", nargs="*", help="optional diagnostic subset")
    args = parser.parse_args()
    names = args.modules or list(MODULES)
    if any(n not in MODULES for n in names):
        parser.error("unknown pure module")
    REPORTS.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="servox-quality-") as work:
        tmp = Path(work)
        stage(tmp)
        # Module dependencies for the staged Go tests must already be cached.
        env = dict(os.environ, GOWORK="off", GOPROXY="off",
                   GOTOOLCHAIN=toolchain(), GOMAXPROCS="2")
        if args.task == "mutation":
            mutation(tmp, names, env)
        else:
            coverage(tmp, names, env)


if __name__ == "__main__":
    main()
