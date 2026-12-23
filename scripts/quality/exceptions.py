"""Require a reviewed, line-local reason for every uncovered executable line.
Markers annotate the report; they never remove either statements or branches.
"""
import argparse
import json
import re
import subprocess
import tempfile
from pathlib import Path

from pure import MODULES, ROOT, pure_files
from rest import profile

MARK = "servox-cov:uncovered:"
HIDDEN = re.compile(r"\b(?:coverage-ignore(?:-file)?|(?:v8|c8|istanbul)\s+ignore)\b", re.I)


def marked(comments, text, executable=None):
    result = {}
    lines = text.splitlines()
    for c in comments:
        val, line = c["Text"], c["Line"]
        if HIDDEN.search(val):
            raise ValueError(f"{line}: masking native coverage counters is forbidden")
        if "servox-cov:" not in val:
            continue
        if not val.startswith("// " + MARK) or not lines[line-1].lstrip().split("//",1)[0].strip():
            raise ValueError(f"{line}: use a trailing, single-line {MARK} explanation")
        reason = val.removeprefix("// " + MARK).strip()
        if len(reason.split()) < 4 or re.fullmatch(r"[\W_\d]+", reason) or re.search(r"\b(?:TBD|FIXME|TODO)\b", reason, re.I):
            raise ValueError(f"{line}: a concrete reason is required")
        if executable is not None and line not in executable:
            raise ValueError(f"{line}: marker is not attached to executable code")
        result[line] = reason
    return result


def require(path, missed, reasons):
    for line in sorted(missed - reasons.keys()):
        yield f"{path}:{line}: uncovered executable line without {MARK} and a reason"


def go_lines(blocks, positions):
    zeros = {span for span, (n,hits) in blocks.items() if n and not hits}
    executable, result, mapped = set(), set(), set()
    for raw in positions:
        point = tuple(raw)
        inside = [span for span in blocks if span[0] <= point < span[1]]
        if not inside:
            continue
        best = max(inside, key=lambda span: (span[0], tuple(-x for x in span[1])))
        if blocks[best][0]:
            executable.add(point[0])
        if best in zeros:
            mapped.add(best)
            result.add(point[0])
    if zeros - mapped:
        raise ValueError(f"unmapped uncovered native block(s): {sorted(zeros - mapped)}")
    return executable, result


def safe_read(file, root):
    if root not in file.parents or ".." in file.relative_to(root).parts or file.resolve() != file or not file.is_file():
        raise ValueError(f"unexpected source in raw profile: {file}")
    return file.read_text()


def audit_go(raw, project_root=ROOT):
    if raw.read_text().splitlines()[:1] != ["mode: atomic"]:
        raise ValueError("the Go audit requires the native merged atomic profile")
    native = profile(raw)
    if not native:
        raise ValueError("empty native profile")
    misses, problems = 0, []
    pure_names = {str(f.relative_to(ROOT)) for m in MODULES for f in pure_files(m)}
    stats = {"pure": [0,0], "remaining": [0,0]}
    with tempfile.TemporaryDirectory(prefix="servox-cov-reasons-") as work:
        parser = Path(work)/"probe"
        subprocess.run(["go","build","-o",str(parser),"./scripts/quality/branchprobe"],cwd=ROOT,check=True)
        for name, blocks in sorted(native.items()):
            text = safe_read(project_root/name, project_root)
            data = json.loads(subprocess.check_output([str(parser),"--lex"],input=text,text=True))
            try:
                executable, lines = go_lines(blocks, data["Code"])
                reasons = marked(data["Comments"], text, executable)
            except ValueError as e:
                problems.append(f"{name}: {e}")
                continue
            misses += len(lines)
            group = stats["pure" if name in pure_names else "remaining"]
            group[0] += len(executable-lines)
            group[1] += len(executable)
            problems.extend(require(name, lines, reasons))
    # Count distinct native source lines separately from native Go statements.
    # A covered token on a shared line does not conceal an unexecuted block.
    for scope, threshold in (("pure",100),("remaining",90)):
        hit, total=stats[scope]
        if total:
            print(f"Go {scope} executable source lines: {hit}/{total} ({hit*100/total:.2f}%).")
            if hit*100 < threshold*total:
                problems.append(f"Go {scope} executable line floor {threshold}% missed: {hit}/{total}")
    return misses, problems


def audit_js(raw, project_root=ROOT):
    data = json.loads(raw.read_text())
    if not data:
        raise ValueError("empty V8 source profile")
    expected = {str(f) for f in (project_root/"web"/"src").rglob("*.ts")
                if not f.name.endswith((".test.ts", ".d.ts")) and "__test__" not in f.parts}
    if expected != set(data):
        raise ValueError(f"V8 production inventory mismatch: missing={sorted(expected-set(data))} extra={sorted(set(data)-expected)}")
    misses, problems = 0, []
    for name, counters in data.items():
        path = Path(name)
        text = safe_read(path, project_root/"web"/"src")
        if counters["path"] != name or set(counters["s"]) != set(counters["statementMap"]):
            raise ValueError(f"inconsistent V8 source map: {name}")
        # A covered statement on the same line cannot hide another missed statement.
        lines = {counters["statementMap"][k]["start"]["line"] for k,hit in counters["s"].items() if hit == 0}
        comments = json.loads(subprocess.check_output(["node",str(ROOT/"scripts/quality/js-comments.mjs")],input=text,text=True))
        try:
            reasons = marked(comments, text, {s["start"]["line"] for s in counters["statementMap"].values()})
        except ValueError as e:
            problems.append(f"{path.relative_to(project_root)}: {e}")
            continue
        misses += len(lines)
        problems.extend(require(str(path.relative_to(project_root)), lines, reasons))
    return misses, problems


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("language",choices=("go","ts"))
    parser.add_argument("profile",type=Path)
    args = parser.parse_args()
    count, errors = (audit_go if args.language=="go" else audit_js)(args.profile)
    if errors:
        raise SystemExit("\n".join(errors))
    print(f"{args.language}: {count} uncovered executable source lines; each has a line-local reason. Raw counters unchanged.")
