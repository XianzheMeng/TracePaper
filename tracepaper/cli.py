import argparse
import json
import os
import shlex
import subprocess
import sys
import time
from dataclasses import asdict, is_dataclass
from pathlib import Path

from filelock import FileLock, Timeout

from . import init, login, open_project, review
from .core import ensure, now, read, save, write


def print_json(data):
    if is_dataclass(data):
        data = asdict(data)
    print(
        json.dumps(
            data,
            indent=2,
            ensure_ascii=False,
            default=lambda x: asdict(x) if is_dataclass(x) else str(x),
        )
    )


def options():
    p = argparse.ArgumentParser(prog="tracepaper")
    p.add_argument("--root", type=Path, default=Path("."))
    p.add_argument(
        "--server", default=os.getenv("TRACEPAPER_SERVER", "http://127.0.0.1:8765")
    )
    p.add_argument("--trust", default=os.getenv("TRACEPAPER_TRUST"))
    p.add_argument("--token-file", default=os.getenv("TRACEPAPER_TOKEN_FILE"))
    cmds = p.add_subparsers(dest="action", required=True)

    def cmd(n):
        return cmds.add_parser(n)

    from .scope import SCOPES, LEVELS

    c = cmd("scan")
    c.add_argument("entry", nargs="?", default="main.py")
    c.add_argument("--scope", choices=SCOPES, default="related")
    c.add_argument("--level", choices=LEVELS, default="process")
    for name in ("include", "exclude", "focus"):
        c.add_argument("--" + name, action="append", default=[])
    c.add_argument("--interval", type=int, default=5)
    c.add_argument("--function", dest="functions", action="append", default=[])
    c.add_argument("--lines", action="append", default=[])
    c.add_argument("--limit-mb", type=int, default=16)
    c.add_argument("--linux", action="store_true")
    c.add_argument("--platform-temp", action="store_true")
    c.add_argument(
        "--api", choices=["off", "metadata", "redacted", "restricted"], default="off"
    )
    c = cmd("main")
    c.add_argument("--out")
    c.add_argument("--submit", action="store_true")
    c.add_argument("--stdin", action="append", type=int, default=[])
    c.add_argument("argv", nargs=argparse.REMAINDER)
    cmd("init").add_argument("--name", default="research")
    for n in (
        "login",
        "connect",
        "status",
        "sync",
        "history",
        "stop",
        "snapshot",
        "shell",
        "claims",
    ):
        cmd(n)
    for name in ("start", "watch"):
        c = cmd(name)
        c.add_argument("--interval", type=int, default=5)
        c.add_argument(
            "--api",
            choices=["off", "metadata", "redacted", "restricted"],
            default="off",
        )
    c = cmd("prove-print")
    c.add_argument("entry")
    c.add_argument("--stdin", type=int, action="append", default=[])
    c.add_argument("--triton")
    c.add_argument("--platform-temp", action="store_true")
    c = cmd("verify-print")
    c.add_argument("file")
    c.add_argument("--start", required=True)
    c.add_argument("--triton")
    c.add_argument("--run")
    c.add_argument("--source", type=Path)
    c.add_argument("--stdout", type=Path)
    c = cmd("run")
    c.add_argument(
        "--platform-temp",
        action="store_true",
        help="send events and observed file versions to the witness for encryption",
    )
    c.add_argument("--linux", action="store_true", help="also request Linux strace")
    c.add_argument("--input", action="append", default=[], metavar="NAME=ARTIFACT_ID")
    c.add_argument("--output", action="append", default=[])
    c.add_argument("--seed", type=int)
    c.add_argument("argv", nargs=argparse.REMAINDER)
    for n in ["dataset", "model"]:
        c = cmd(n)
        c.add_argument("path")
        c.add_argument("--name", required=True)
        if n == "dataset":
            c.add_argument("--key", default="id")
            c.add_argument("--parent", action="append", default=[])
            c.add_argument("--reference")
    c = cmd("diff")
    c.add_argument("a")
    c.add_argument("b")
    c.add_argument("--key")
    cmd("calls").add_argument("run")
    cmd("lineage").add_argument("item")
    c = cmd("restore")
    c.add_argument("run")
    c.add_argument("--into", required=True)
    cmd("bind").add_argument("--spec", required=True)
    for n in ["audit", "export"]:
        c = cmd(n)
        c.add_argument("--claim", action="append", required=n == "audit")
        if n == "export":
            c.add_argument("--out", default="paper.trace")
            c.add_argument("--omit-data", action="store_true")
            c.add_argument("--run", action="append")
    for n in ["submit", "verify", "review", "archive"]:
        c = cmd(n)
        c.add_argument("file")
        if n == "submit":
            c.add_argument("--previous")
        if n == "archive":
            c.add_argument("--upload", action="store_true", required=True)
        if n == "verify":
            c.add_argument("--policy")
        if n == "review":
            c.add_argument("--inspect")
    c = cmd("download")
    c.add_argument("submission")
    c.add_argument("--into", required=True)
    c = cmd("timeline")
    c.add_argument("file")
    c.add_argument("--run")
    c.add_argument("--html")
    c.add_argument("--at", type=int)
    c.add_argument("--into")
    c = cmd("grant")
    c.add_argument("submission")
    c.add_argument("--expires", required=True)
    c.add_argument("--role", default="reviewer", choices=["reviewer", "editor"])
    cmd("revoke").add_argument("grant_id")
    return p.parse_args()


def is_running(home):
    try:
        with FileLock(str(home / "watch.lock"), timeout=0):
            return False
    except Timeout:
        return True


def watch(p, a):
    with FileLock(str(p.home / "watch.lock"), timeout=0):
        stop = p.home / "stop"
        stop.unlink(missing_ok=True)
        p.start(interval_s=a.interval, api=a.api)
        save(p.home / "watcher", dict(pid=os.getpid(), started=now()), replace=True)
        try:
            while not stop.exists():
                time.sleep(0.25)
        except KeyboardInterrupt:
            pass
        finally:
            p.stop()
            (p.home / "watcher").unlink(missing_ok=True)
            stop.unlink(missing_ok=True)


def command(a):
    action = a.action
    if action in ("scan", "main") and not (a.root / ".tracepaper").exists():
        ensure(
            (a.root / (a.entry if action == "scan" else "main.py")).is_file(),
            "missing entry",
        )
        init(a.root, name=a.root.resolve().name, trust=a.trust)
    if action == "scan":
        return open_project(a.root).scan(
            a.entry,
            scope=a.scope,
            level=a.level,
            include=a.include,
            exclude=a.exclude,
            focus=a.focus,
            functions=a.functions,
            lines=a.lines,
            interval_s=a.interval,
            limit_mb=a.limit_mb,
            linux=a.linux,
            api=a.api,
            platform_temp=a.platform_temp,
        )
    if action == "init":
        return dict(project=init(a.root, name=a.name, trust=a.trust).id)
    if action == "verify-print":
        ensure(a.trust, "provide an independently trusted key")
        v = review(a.file, trust=a.trust)
        ensure(a.run or len(v.m["runs"]) == 1, "select --run")
        return v.verify_print(
            a.run or next(iter(v.m["runs"])),
            expected_start=a.start,
            cli=a.triton,
            expected_source=a.source.read_bytes() if a.source else None,
            expected_stdout=a.stdout.read_bytes() if a.stdout else None,
        )
    if action in ["verify", "review", "timeline"]:
        ensure(a.trust or action == "timeline", "--trust is required")
        r = review(a.file, trust=a.trust)
        if action == "timeline":
            rid = a.run or next(iter(r.m["runs"]))
            if a.html:
                return r.html(a.html)
            if a.at is not None:
                ensure(a.into, "provide --into")
                return r.restore_at(rid, a.at, into=a.into)
            return list(r.timeline(rid))
        if action == "review":
            return (
                r.inspect(a.inspect)
                if a.inspect
                else dict(
                    index=r.index,
                    claims=r.m["claims"],
                    runs=list(r.m["runs"]),
                    missing=r.m["missing"],
                    commitments={i: r.seal_status(i) for i in r.m["runs"]},
                )
            )
        r.verify(
            trust=a.trust,
            scopes=["integrity", "lineage", "time", "execution", "source", "score"],
        )
        if a.policy:
            for c in r.m["claims"]:
                r.recalculate(c["id"], policy=a.policy)
        if any("print_spec" in rec for rec in r.m["runs"].values()):
            print(
                "Use verify-print --start with the independent start fingerprint. Generic verification does not verify the VM proof.",
                file=sys.stderr,
            )
            raise SystemExit(3)
        report = r.report()
        print_json(
            dict(
                **asdict(report), commitments={i: r.seal_status(i) for i in r.m["runs"]}
            )
        )
        if any(x.verdict == "CONTRADICTED" for x in report.findings):
            raise SystemExit(2)
        if any(
            "segments" in run and r.seal_status(i) not in ("COUNTERSIGNED", "SEALED")
            for i, run in r.m["runs"].items()
        ):
            raise SystemExit(3)
        if any(
            x.verdict != "VERIFIED"
            and (
                x.scope in ["integrity", "lineage"]
                or (x.scope == "score" and r.claim(x.claim_id)["rule"] != "record@1")
            )
            for x in report.findings
        ):
            raise SystemExit(3)
        return
    p = (
        None
        if action in ("grant", "revoke", "login", "archive", "download")
        else open_project(a.root)
    )
    token = (
        Path(a.token_file).read_text(encoding="utf8").strip()
        if a.token_file
        else os.getenv("TRACEPAPER_TOKEN")
    )
    s = None
    if token:
        server = p.cfg.get("server") if p else None
        ensure(
            not server or server == a.server.rstrip("/"),
            "server differs from pinned project",
        )
        s = login(
            a.server, trust=a.trust or (p.cfg.get("trust") if p else None), token=token
        )
    if action in [
        "login",
        "connect",
        "sync",
        "submit",
        "archive",
        "download",
        "grant",
        "revoke",
    ]:
        ensure(s, "set token and trust first")
    if action == "login":
        return dict(authenticated=True, kid=s.request("GET", "overview")["kid"])
    if action == "grant":
        return s.grant(a.submission, expires_at=a.expires, role=a.role)
    if action == "revoke":
        return s.revoke(a.grant_id)
    if action == "download":
        return s.download(a.submission, into=a.into)
    if action == "archive":
        return s.archive(
            read(a.file)["index"]["record"]["body"]["id"], a.file, upload=a.upload
        )
    if action == "connect":
        return s.connect(p)
    if s and p.cfg.get("server"):
        p.attach(s)
    if action == "main":
        result = p.main(
            a.argv[1:] if a.argv[:1] == ["--"] else a.argv,
            stdin=a.stdin,
            out=a.out,
            submit=a.submit,
        )
        print("TracePaper", result.bundle.path, file=sys.stderr)
        if result.submission:
            print("Submission", result.submission.id, file=sys.stderr)
        if result.run.gaps:
            print("Capture gaps", result.run.gaps, file=sys.stderr)
        raise SystemExit(
            result.run.exit_code if result.run.exit_code is not None else 1
        )
    if action == "start":
        ensure(not is_running(p.home), "already running")
        (p.home / "watcher").unlink(missing_ok=True)
        env = os.environ.copy()
        if a.token_file:
            env["TRACEPAPER_TOKEN_FILE"] = str(Path(a.token_file).resolve())
        argv = [
            sys.executable,
            "-m",
            "tracepaper",
            "--root",
            str(p.root),
            "--server",
            a.server,
        ]
        if a.trust:
            argv += ["--trust", str(Path(a.trust).resolve())]
        argv += ["watch", "--interval", str(a.interval), "--api", a.api]
        kw = (
            {
                "creationflags": subprocess.CREATE_NO_WINDOW
                | subprocess.CREATE_NEW_PROCESS_GROUP
            }
            if os.name == "nt"
            else {"start_new_session": True}
        )
        with (p.home / "watch.log").open("ab") as f:
            child = subprocess.Popen(
                argv, stdin=subprocess.DEVNULL, stdout=f, stderr=f, env=env, **kw
            )
        for _ in range(120):
            if child.poll() is not None:
                raise ValueError("watch failed; see .tracepaper/watch.log")
            if (p.home / "watcher").exists() and is_running(p.home):
                return read(p.home / "watcher")
            time.sleep(0.1)
        return dict(pid=child.pid, status="starting")
    if action == "watch":
        return watch(p, a)
    if action == "stop":
        if is_running(p.home):
            write(p.home / "stop", b"1", replace=True)
            for _ in range(120):
                if not is_running(p.home):
                    break
                time.sleep(0.25)
        return dict(running=is_running(p.home))
    if action == "status":
        return dict(running=is_running(p.home), project=p.id, **asdict(p.status()))
    if action == "snapshot":
        return p.snapshot()
    if action == "sync":
        s.connect(p)
        return p.status()
    if action == "history":
        return p.history()
    if action == "claims":
        return p.docs("claim")
    if action == "dataset":
        return p.dataset(
            a.path, name=a.name, key=a.key, parents=a.parent, reference=a.reference
        )
    if action == "model":
        return p.model(a.path, name=a.name)
    if action == "prove-print":
        return p.run_proven(
            a.entry,
            stdin=a.stdin,
            cli=a.triton,
            platform_temp=a.platform_temp,
            on_authorized=lambda pin: print("start", pin, file=sys.stderr, flush=True),
        )
    if action == "run":
        from . import Files, Python, Process, Linux

        r = p.run(
            platform_temp=a.platform_temp,
            collectors=[Files(), Python(), Process(), Linux()] if a.linux else None,
            command=a.argv[1:] if a.argv[:1] == ["--"] else a.argv,
            inputs=dict(x.split("=", 1) for x in a.input),
            outputs=a.output,
            seed=a.seed,
        )
        print_json(r)
        if r.exit_code != 0 or r.gaps:
            raise SystemExit(1)
        return
    if action == "shell":
        print(
            "Tracked argv REPL. Use tracepaper run for explicit input/output bindings. Type exit to finish."
        )
        while True:
            try:
                line = input("tp> ").strip()
            except EOFError:
                break
            if line in ["exit", "quit"]:
                break
            if line:
                print_json(p.run(shlex.split(line), inputs={}, outputs=[]))
        return
    if action == "restore":
        return p.restore(a.run, into=a.into)
    if action == "calls":
        return p.calls(a.run)
    if action == "lineage":
        return p.lineage(a.item)
    if action == "diff":
        return p.diff(a.a, a.b, key=a.key)
    if action == "bind":
        c = p.bind(**read(a.spec))
        p.sync()
        return c
    if action == "audit":
        return p.audit(
            a.claim,
            scopes=["integrity", "lineage", "score", "source", "time", "execution"],
        )
    if action == "export":
        return p.export(a.out, claims=a.claim, runs=a.run, include_data=not a.omit_data)
    if action == "submit":
        from .core import Bundle, digest

        m = read(a.file)["manifest"]
        return s.submit(
            Bundle(Path(a.file), digest(m), tuple(m["missing"])),
            project_id=p.id,
            previous=a.previous,
        )


def main():
    try:
        data = command(options())
        if data is not None:
            print_json(data)
    except Exception as e:
        print(f"ERROR {type(e).__name__}: {e}", file=sys.stderr)
        raise SystemExit(1)
