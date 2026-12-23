"""Independently enforce the 90% non-pure floor, including functions and decisions."""
from collections import defaultdict
import json
import os
from pathlib import Path
import subprocess
import shutil
import tempfile

from entrypoints import main as cli
from pure import MODULES, REPORTS, ROOT, pure_files, stage, toolchain


def profile(path):
    blocks = defaultdict(dict)
    for row in path.read_text().splitlines()[1:]:
        span, size, hits = row.split()
        name, coords = span.split(":")
        a, b = [tuple(map(int, point.split("."))) for point in coords.split(",")]
        f = blocks[name.removeprefix("servox/")]
        n, old = f.get((a,b), (int(size),0))
        if n != int(size):
            raise ValueError(f"mismatched block {span}")
        f[(a,b)] = (n, old+int(hits))
    return blocks


def floor(title, tested, total):
    if not total:
        raise ValueError(f"empty {title} inventory")
    print(f"Non-pure {title}: {tested}/{total} ({tested*100/total:.2f}%)", flush=True)
    return 100*tested >= 90*total


def main():
    source = profile(ROOT/"coverage.out")
    exclude = {str(f.relative_to(ROOT)) for m in MODULES for f in pure_files(m)}
    files = sorted(source.keys() - exclude)
    total = sum(n for f in files for n, _ in source[f].values())
    tested = sum(n for f in files for n, v in source[f].values() if v)
    good = floor("Go statements",tested,total)
    REPORTS.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="servox-decisions-") as work:
        tmp=Path(work)
        env=dict(os.environ,GOWORK="off",GOTOOLCHAIN=toolchain(),GOPROXY="off",
                 GOLANGCI_LINT=os.environ.get("GOLANGCI_LINT",str(ROOT/"bin/tools/golangci-lint")))
        binary=tmp/"probe"
        subprocess.run(["go","build","-o",str(binary),"./scripts/quality/branchprobe"],
                       cwd=ROOT,env=env,check=True)
        # Native go -cover instruments the on-disk files, not replacement
        # files given to go -overlay. Stage only project sources and declared
        # build/test fixtures; never copy the checkout or runtime data.
        stage(tmp)
        goenv=subprocess.check_output(["go","list","-f","{{.Dir}}","./..."],cwd=ROOT,env=env,text=True)
        for directory in goenv.splitlines():
            for src in Path(directory).glob("*.go"):
                if not src.is_file() or src.resolve()!=src or ROOT not in src.parents:
                    raise ValueError(f"invalid project Go source {src}")
                dest=tmp/src.relative_to(ROOT)
                dest.parent.mkdir(parents=True,exist_ok=True)
                shutil.copyfile(src,dest)
        fixtures=[ROOT/".golangci.yml",ROOT/"web/dist/index.html"]
        fixtures += [p for p in (ROOT/"web/dist/assets").iterdir()
                     if p.suffix in (".js",".css")]
        for src in fixtures:
            if not src.is_file() or src.resolve()!=src:
                raise ValueError(f"invalid build fixture {src}")
            dest=tmp/src.relative_to(ROOT);dest.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(src,dest)
        markers={}
        for file in files:
            staged=tmp/file
            if not staged.is_file():
                raise ValueError(f"missing staged source {file}")
            subprocess.run([str(binary),str(staged)],check=True)
            output=subprocess.check_output([str(binary),"--points",str(staged)],text=True)
            markers[file]=json.loads(output) or []
        path=tmp/"decisions.cover"
        subprocess.run(["go","test","-race","-coverpkg=./...",
                        "-coverprofile="+str(path),"./..."],cwd=tmp,env=env,check=True)
        cli(path,tmp)
        hits=profile(path)
        tally=defaultdict(lambda:[0,0])
        unknown=[]
        missing=[]
        for file, marks in markers.items():
            spans=hits[file]
            for m in marks:
                point=m["Line"],m["Col"]
                candidates=[((a,tuple(-v for v in b)),v)
                            for (a,b),(_,v) in spans.items() if a<=point<b]
                if not candidates:
                    unknown.append(f'{file}:{point[0]}.{point[1]}')
                    continue
                count=tally[m["Kind"]]
                seen=bool(max(candidates)[1])
                count[0]+=seen
                if not seen:
                    lines=(tmp/file).read_text().splitlines();i=point[0]-1
                    context=" ".join(x.strip() for x in lines[max(0,i-1):i+8])
                    missing.append(f"{file}:{point[0]} {m['Kind']}: {context}")
                count[1]+=1
        (REPORTS/"rest-misses.txt").write_text("\n".join(missing)+"\n")
        if unknown:
            raise ValueError("unmapped counters: " + ", ".join(unknown))
        for kind in ("branch","function"):
            a,b=tally[kind];good=floor(kind,a,b) and good
    if not good:
        raise SystemExit("90% non-pure coverage floor missed")


if __name__=="__main__":
    main()
