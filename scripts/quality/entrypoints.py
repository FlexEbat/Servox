"""Run covered, real CLI commands on temporary inputs and merge native Go counters."""
from contextlib import closing

import base64
import hashlib
import http.client
import json
import shutil
import sqlite3
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time

from pure import toolchain

ROOT = Path(__file__).resolve().parents[2]
REPORTS = ROOT / "bin" / "quality"


def invoke(exe, cwd, env, args=(), status=0, contains="", stdin=""):
    p = subprocess.run([str(exe), *args], cwd=cwd, env=env, input=stdin,
                       capture_output=True, text=True, timeout=15, check=False)
    if p.returncode != status or contains not in p.stdout + p.stderr:
        raise RuntimeError(f"{exe.name} {args} returned {p.returncode}: {p.stderr}")
    return p.stdout, p.stderr


def serve(exe, cwd, env, key=None, state=None, fallback=False):
    # Config disallows port zero. Reserve an ephemeral loopback port and
    # release it just before launching (a collision is a test failure).
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    key = key or cwd / "master.key"
    if not key.exists():
        invoke(exe, cwd, env, ["keygen", "--out", str(key)])
    material = key.read_text().strip()
    config = dict(env, SERVOX_LISTEN=f"127.0.0.1:{port}", SERVOX_DATA_DIR=str(state or cwd / "state"))
    if fallback:
        config["SERVOX_MASTER_KEY"] = material
    else:
        config["SERVOX_MASTER_KEY_FILE"] = str(key)
    p = subprocess.Popen([str(exe), "serve"], cwd=cwd, env=config,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        until = time.monotonic() + 15
        while time.monotonic() < until:
            if p.poll() is not None:
                raise RuntimeError(f"server exited before ready: {p.communicate()}")
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=0.5)
            try:
                c.request("GET", "/healthz")
                r = c.getresponse()
                if r.status != 200 or r.getheader("X-Request-ID") is None:
                    raise RuntimeError(f"unexpected health response: {r.status}")
                r.read()
                break
            except (ConnectionError, TimeoutError):
                time.sleep(0.05)
            finally:
                c.close()
        else:
            raise RuntimeError("local server did not become ready")
        p.send_signal(signal.SIGTERM)
        logs, errors = p.communicate(timeout=10)
        if material in logs + errors:
            raise RuntimeError("synthetic master key was printed")
        if fallback and "environment fallback" not in logs:
            raise RuntimeError("missing fallback warning")
        if p.returncode or "server stopped" not in logs or errors:
            raise RuntimeError(f"shutdown failed with exit {p.returncode}")
        # Return only the count; never put the actual one-time credential in
        # test output, artifacts, exceptions or subprocess command arguments.
        return sum("setup_token" in json.loads(line) for line in logs.splitlines())
    finally:
        if p.poll() is None:
            p.kill()
            p.wait(timeout=5)


def verify_keys(exe, cwd, env):
    """Drive the production CLI against disposable loopback-only data; never open operator storage."""
    state, old, new, other = (cwd / n for n in ("state", "master.key", "next.key", "unused.key"))
    if serve(exe, cwd, env, old, state, fallback=True) != 1 or serve(exe, cwd, env, old, state) != 0:
        raise RuntimeError("initial setup token must be logged exactly once across restarts")
    for path in (new, other):
        stdout, stderr = invoke(exe, cwd, env, ["keygen", "--json", "--out", str(path)])
        raw = base64.b64decode(path.read_bytes(), validate=False)
        if json.loads(stdout) != {"fingerprint": hashlib.sha256(raw).hexdigest()[:8]} or stderr or path.stat().st_mode & 0o777 != 0o600:
            raise RuntimeError("incorrect keygen output or permissions")
    invoke(exe, cwd, env, ["keygen", "--out", str(new)], status=1, contains="must be new")
    args = ["rekey", "--new-key-file", str(new)]
    working = dict(env, SERVOX_DATA_DIR=str(state), SERVOX_MASTER_KEY_FILE=str(old))
    invoke(exe, cwd, dict(working, SERVOX_DATA_DIR="relative"), args, status=1, contains="absolute")
    invoke(exe, cwd, dict(env, SERVOX_DATA_DIR=str(state)), args, status=1, contains="key is required")
    invoke(exe, cwd, working, ["rekey", "--new-key-file", str(cwd/"absent")], status=1, contains="missing")
    invoke(exe, cwd, dict(working, SERVOX_MASTER_KEY_FILE=str(other)), args, status=1, contains="wrong master key")
    with closing(sqlite3.connect(state/"main.db")) as db, db:
        initial = db.execute("SELECT value FROM meta WHERE key='master_key_check'").fetchone()[0]
        db.execute("INSERT INTO variable(name, scope_type, scope_id, value_enc, is_secret, updated_by, updated_at) VALUES('tmp', 'global', NULL, 'invalid-frame', 1, 0, '')")
    invoke(exe, cwd, working, args, status=1, contains="key rotation failed")
    with closing(sqlite3.connect(state/"main.db")) as db, db:
        if db.execute("SELECT value FROM meta WHERE key='master_key_check'").fetchone()[0] != initial:
            raise RuntimeError("failed rotation modified key check")
        db.execute("DELETE FROM variable WHERE name='tmp'")
    with closing(sqlite3.connect(state/"main.db")) as db, db:
        opaque = json.dumps({"nested": [{"fixture": initial}]})
        db.execute("INSERT OR REPLACE INTO setting(key,value) VALUES('oidc',?)", (opaque,))
    invoke(exe, cwd, working, args, status=1, contains="cannot rotate a sealed OIDC configuration")
    with closing(sqlite3.connect(state/"main.db")) as db, db:
        if db.execute("SELECT value FROM setting WHERE key='oidc'").fetchone()[0] != opaque or db.execute("SELECT value FROM meta WHERE key='master_key_check'").fetchone()[0] != initial:
            raise RuntimeError("unrecognized OIDC storage was changed")
        db.execute("UPDATE setting SET value='{}' WHERE key='oidc'")
    # BUG-19: a rejected deferred COMMIT is not proof of rollback. Preserve
    # one old-key recovery copy, report its path, and never replace it on retry.
    with closing(sqlite3.connect(state/"main.db")) as db, db:
        db.executescript("""CREATE TABLE s1_parent(id INTEGER PRIMARY KEY);
        CREATE TABLE s1_child(id INTEGER REFERENCES s1_parent(id) DEFERRABLE INITIALLY DEFERRED);
        CREATE TRIGGER reject_late_commit AFTER UPDATE ON meta WHEN NEW.value<>OLD.value
        BEGIN INSERT INTO s1_child VALUES(42); END;""")
    retained = None
    for attempt in range(2):
        out, err = invoke(exe, cwd, working, args, status=1, contains="retained recovery path")
        copies = list(state.glob("main-before-rekey-*.db"))
        if out or len(copies) != 1 or str(copies[0]) not in err or "both keys" not in err:
            raise RuntimeError("ambiguous CLI receipt missing recovery information")
        current = (copies[0], copies[0].stat().st_ino, copies[0].read_bytes())
        if attempt and current != retained:
            raise RuntimeError("retry changed the existing recovery snapshot")
        retained = current
    # BUG-59/60: inspect only the immutable standalone owned snapshot. A
    # normal SQLite open can create WAL/SHM companions at the recovery name;
    # Python's connection context manager commits but does not close it.
    aliases = [p for p in state.glob(".servox-backup-*.tmp")
               if p.is_file() and p.stat().st_ino == retained[1]]
    if len(aliases) != 1 or aliases[0].is_symlink():
        raise RuntimeError("ambiguous recovery did not retain the owned private alias")
    with closing(sqlite3.connect(retained[0].as_uri()+"?mode=ro&immutable=1", uri=True)) as recovered:
        if recovered.execute("PRAGMA integrity_check").fetchone() != ("ok",) or recovered.execute("SELECT value FROM meta WHERE key='master_key_check'").fetchone() != (initial,):
            raise RuntimeError("recovery copy is not the previous state")
    for path in (retained[0], aliases[0]):
        if any(os.path.lexists(str(path)+suffix) for suffix in ("-wal", "-shm", "-journal")):
            raise RuntimeError("recovery inspection created or encountered a companion")
    serve(exe, cwd, env, old, state)
    # Simulate the owner's explicit inspection/archival of both verified names
    # in this disposable fixture. Never unlink an unrecognized entry.
    retained[0].rename(cwd/"verified-recovery.db")
    aliases[0].rename(cwd/"verified-recovery-private-link.db")
    with closing(sqlite3.connect(state/"main.db")) as db, db:
        db.executescript("DROP TRIGGER reject_late_commit; DROP TABLE s1_child; DROP TABLE s1_parent;")
    fallback = dict(env, SERVOX_DATA_DIR=str(state), SERVOX_MASTER_KEY=old.read_text().strip())
    out, err = invoke(exe, cwd, fallback, args + ["--json"])
    data = json.loads(out)
    if not data["changed"] or "warning" not in err or old.read_text().strip() in out + err:
        raise RuntimeError("fallback rekey warning or receipt was incorrect")
    backup = Path(data["backup"])
    if backup.parent != state or backup.stat().st_mode & 0o777 != 0o600:
        raise RuntimeError("private backup was not created")
    out, _ = invoke(exe, cwd, working, args + ["--json"])
    if json.loads(out) != {"changed": False, "backup": ""}:
        raise RuntimeError("repeat rekey changed storage")
    invoke(exe, cwd, working, ["serve"], status=1, contains="wrong master key")
    serve(exe, cwd, env, new, state)
    restored = cwd / "restored"
    restored.mkdir(mode=0o700)
    shutil.copyfile(backup, restored/"main.db")
    (restored/"main.db").chmod(0o600)
    if (restored/"metrics.db").exists():
        raise RuntimeError("main-only restore fixture unexpectedly contains metrics")
    serve(exe, cwd, env, old, restored)
    with closing(sqlite3.connect(restored/"metrics.db")) as metrics:
        if metrics.execute("PRAGMA user_version").fetchone() != (1,) or metrics.execute("SELECT count(*) FROM sample_raw").fetchone() != (0,):
            raise RuntimeError("main-only restoration did not initialize empty v1 metrics")
    with closing(sqlite3.connect(restored/"main.db")) as db, db:
        db.execute("DELETE FROM meta WHERE key='setup_active'")
        db.execute("CREATE TRIGGER reject_initial_setup BEFORE INSERT ON meta WHEN NEW.key='setup_active' BEGIN SELECT RAISE(ABORT,'fixture refusal'); END")
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    fixture = dict(working, SERVOX_DATA_DIR=str(restored), SERVOX_LISTEN=f"127.0.0.1:{port}")
    invoke(exe, cwd, fixture, ["serve"], status=1, contains="cannot initialize first-user setup")
    with closing(sqlite3.connect(restored/"main.db")) as db, db:
        db.execute("DROP TRIGGER reject_initial_setup")
        db.execute("DELETE FROM meta WHERE key='master_key_check'")
        db.execute("CREATE TRIGGER reject_marker BEFORE INSERT ON meta BEGIN SELECT RAISE(ABORT,'fixture refusal'); END")
    invoke(exe, cwd, dict(working, SERVOX_DATA_DIR=str(restored)), ["serve"], status=1, contains="cannot verify protected storage")
    print("Verified single-use first-start logging, fail-closed bootstrap, actual keygen, missing/wrong keys, HTTP startup, atomic rekey, idempotency, protected backup, bounded recovery and restore.", flush=True)


def combine_profiles(unit, cli, dest):
    blocks = {}
    for source in (unit, cli):
        mode, *rows = source.read_text().splitlines()
        if mode != "mode: atomic":
            raise ValueError(f"{source}: incompatible coverage mode {mode}")
        for row in rows:
            span, size, count = row.split()
            n, times = blocks.get(span, (size, 0))
            if n != size:
                raise ValueError(f"mixed-source block {span}")
            blocks[span] = (n, times + int(count))
    if not blocks:
        raise ValueError("empty Go profile")
    dest.write_text("mode: atomic\n" + "".join(
        f"{span} {n} {times}\n" for span, (n, times) in sorted(blocks.items())
    ))


def main(unit=None, build_root=ROOT):
    REPORTS.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="servox-entrypoints-") as work:
        tmp = Path(work)
        bins, counters, fixture = (tmp / name for name in ("bin", "counts", "project"))
        for path in (bins, counters, fixture):
            path.mkdir()
        # Do not let an operator's serve configuration leak into the test.
        env = {k:v for k,v in os.environ.items() if not k.startswith("SERVOX_")}
        env.update(GOWORK="off", GOPROXY="off", GOCOVERDIR=str(counters),
                   GOTOOLCHAIN=toolchain(), GORACE="atexit_sleep_ms=0")
        packages = ["cmd/servox", "scripts/check-commit-msg", "scripts/check-docs",
                    "scripts/check-criteria", "scripts/lint-rules", "scripts/quality/branchprobe"]
        subprocess.run(["go", "build", "-race", "-cover", "-covermode=atomic",
                        "-coverpkg=./...",
                        "-o", str(bins), *("./"+p for p in packages)],
                       cwd=build_root, env=env, check=True)
        # The binaries under test get no operator credentials or override environment.
        runtime = {k: env[k] for k in ("PATH", "GOCOVERDIR", "GORACE") if k in env}
        runtime.update(HOME=str(tmp), TMPDIR=str(tmp))
        for directory in ("cmd", "internal", "scripts", "web", "web/src"):
            (fixture / directory).mkdir()
        invoke(bins/"servox",fixture,runtime,status=2,contains="Usage: servox serve")
        verify_keys(bins/"servox",fixture,runtime)
        invoke(bins/"check-commit-msg",fixture,runtime,stdin="test(coverage): verify cli\n")
        invoke(bins/"check-commit-msg",fixture,runtime,stdin="invalid\n",status=1)
        invoke(bins/"check-docs",fixture,runtime,status=1,contains="tech.md")
        spec = "Version: v1\nLocalization: deferred\n## 15. Slices\n### Slice 0A: Base\nAcceptance criteria\n1. A route answers.\n"
        (fixture/"tech.md").write_text(spec)
        invoke(bins/"check-docs",fixture,runtime)
        invoke(bins/"check-criteria",fixture,runtime,status=1,contains="S0A.1")
        (fixture/"web/src/route.test.ts").write_text('test("S0A.1 route", () => {});\n')
        invoke(bins/"check-criteria",fixture,runtime,contains="Every required criterion")
        invoke(bins/"lint-rules",fixture,runtime)
        sample=fixture/"cmd/example.go"
        sample.write_text("not Go")
        invoke(bins/"lint-rules",fixture,runtime,status=1,contains="expected")
        invoke(bins/"branchprobe",fixture,runtime,status=2,contains="usage")
        invoke(bins/"branchprobe",fixture,runtime,["--lex"],stdin="package fixture",contains='"Code"')
        invoke(bins/"branchprobe",fixture,runtime,["--lex"],stdin="\x00",status=1)
        invoke(bins/"branchprobe",fixture,runtime,["--points",str(sample)],status=1)

        invoke(bins/"branchprobe",fixture,runtime,[str(sample)],status=1)
        sample.write_text("package command\nfunc Value() int{return 1}\n")
        invoke(bins/"branchprobe",fixture,runtime,[str(sample)])
        invoke(bins/"branchprobe",fixture,runtime,["--points",str(sample)],contains='"Kind":"function"')
        if "_ = 0" not in sample.read_text():
            raise RuntimeError("branchprobe CLI did not instrument the sample")
        cli = tmp/"cli.cover" if build_root != ROOT else REPORTS/"cli.cover"
        subprocess.run(["go","tool","covdata","textfmt","-i="+str(counters),"-o="+str(cli)],
                       cwd=ROOT,env=env,check=True)
        unit=unit or ROOT/"coverage.out"
        merged=tmp/"merged.cover"
        combine_profiles(unit,cli,merged)
        # Keep coverage.out as the normal native Go profile for other tools.
        unit.write_bytes(merged.read_bytes())
        print("Verified actual CLI exit codes, temporary local HTTP and graceful shutdown.")


if __name__ == "__main__":
    main()
