"""Explicit author-side execution only. A working copy is not a security boundary."""

import os
import platform
import threading
import subprocess
import sys
import tempfile
from dataclasses import asdict
from importlib.metadata import distributions
from pathlib import Path

from .core import (
    MAX,
    canon,
    ensure,
    now,
    parse,
    read,
    refid,
    run_obj,
    safe,
    sha,
    uid,
    write,
)


class Mirror:
    """Tail regular log files so interactive stdout remains visible without pipe deadlocks."""

    def __init__(self, temp):
        self.temp = temp
        self.stop = threading.Event()
        self.workers = []

    def tail(self, name, stream):
        with (self.temp / name).open("rb") as f:
            while True:
                raw = f.read(65536)
                if raw:
                    if hasattr(stream, "buffer"):
                        stream.buffer.write(raw)
                    else:
                        stream.write(raw.decode("utf8", "replace"))
                    stream.flush()
                elif self.stop.is_set():
                    break
                else:
                    self.stop.wait(0.04)

    def start(self):
        for name, stream in (("stdout", sys.stdout), ("stderr", sys.stderr)):
            t = threading.Thread(target=self.tail, args=(name, stream), daemon=True)
            t.start()
            self.workers.append(t)

    def finish(self):
        self.stop.set()
        for t in self.workers:
            t.join()


def execute(
    p,
    command,
    inputs,
    outputs,
    seed,
    api,
    collectors,
    platform_temp,
    proof_options=None,
    scan=None,
):
    ensure(
        command and not isinstance(command, str) and not isinstance(outputs, str),
        "use argv and output list",
    )
    argv = list(map(str, command))
    mode = api or p.cfg["api"]
    ensure(mode in ("off", "metadata", "redacted", "restricted"), "api mode")
    artifacts = p.docs("art")
    ins = {safe(k): refid(v) for k, v in inputs.items()}
    outs = [safe(k) for k in outputs]
    ensure(
        set(ins.values()) <= artifacts.keys()
        and not set(ins) & set(outs)
        and len(outs) == len(set(outs)),
        "check input/output paths",
    )
    snap = scan[1] if scan else p.snapshot(note="run")
    inplace = bool(scan and not proof_options)
    rid = uid("run")
    r = dict(
        id=rid,
        snapshot=snap.id,
        command=argv,
        seed=seed,
        expected=outs,
        inputs=ins,
        environment=dict(
            python=platform.python_version(),
            system=platform.system(),
            machine=platform.machine(),
            packages=sorted(
                {
                    (d.metadata.get("Name") or "unknown") + "==" + d.version
                    for d in distributions()
                    if d.version
                }
            ),
        ),
        api=mode,
        platform_temp=bool(platform_temp),
        started=now(),
    )
    if scan:
        r["scope"] = scan[0]
    if proof_options:
        from .printproof import spec, prove

        values, cli, callback = proof_options
        file_id = parse(p.raw(snap.digest))[argv[-1]]
        source = p.raw(p.docs("art")[file_id]["blob"])
        r["print_spec"] = spec(argv[-1], source, values)
    start = r.copy()
    p.event("start", start, rid)
    p.sync()
    if proof_options:
        pin = p.start_pin(rid)
        if callback:
            callback(pin)
    gaps = []
    r.update(
        state="interrupted",
        exit_code=None,
        outputs={},
        output_info={},
        calls=[],
        logs={},
        gaps=gaps,
    )
    parent_ids = [snap.id, *ins.values()]
    from .recording import Recording

    recorder = None
    proc = None
    interrupted = False
    prepared = p.home / "running" / (rid + ".json")
    write(prepared, p.box.encrypt(canon(start)))
    with tempfile.TemporaryDirectory(prefix="tp-") as tmp:
        mirror = Mirror(Path(tmp)) if scan else None
        root = p.root if inplace else Path(tmp) / "work"
        if not inplace:
            root.mkdir()
        dest = Path(tmp) / "calls"
        dest.mkdir()
        env = {
            k: v
            for k, v in os.environ.items()
            if not k.upper().startswith("TRACEPAPER_")
        }
        env.update(
            TRACEPAPER_ACTIVE=rid,
            TRACEPAPER_CALLS=str(dest),
            TRACEPAPER_CAPTURE=mode,
            PYTHONDONTWRITEBYTECODE="1",
            PYTHONUNBUFFERED="1",
        )
        if seed is not None:
            env["TRACEPAPER_SEED"] = str(seed)
        try:
            if not inplace:
                p._materialize(r, root)
            every = scan[0]["options"]["interval_s"] if scan else p.cfg["interval"]
            with (
                (Path(tmp) / "stdout").open("wb") as out,
                (Path(tmp) / "stderr").open("wb") as err,
            ):
                actual = (
                    [sys.executable, *argv[1:]]
                    if argv[0] in ("python", "python3")
                    else argv
                )
                srcin = None
                if proof_options:
                    srcin = Path(tmp) / "stdin"
                    srcin.write_bytes(
                        b"".join(f"{n}\n".encode("ascii") for n in values)
                    )
                    ensure(
                        (root / argv[-1]).read_bytes() == source,
                        "working source changed",
                    )
                recorder = Recording(
                    p, r, root, env, actual, collectors, temp=Path(tmp)
                )
                if mirror:
                    mirror.start()
                import contextlib

                with (
                    srcin.open("rb") if srcin else contextlib.nullcontext(None)
                ) as user_input:
                    proc = subprocess.Popen(
                        recorder.start(),
                        env=env,
                        cwd=root,
                        stdin=user_input,
                        stdout=out,
                        stderr=err,
                        shell=False,
                    )
                recorder.emit("runner", "started", pid=proc.pid)
                while True:
                    try:
                        r["exit_code"] = proc.wait(timeout=every)
                        break
                    except subprocess.TimeoutExpired:
                        recorder.flush()
                        p.event(
                            "tick",
                            dict(
                                run=rid,
                                stdout=os.fstat(out.fileno()).st_size,
                                stderr=os.fstat(err.fileno()).st_size,
                            ),
                            rid,
                        )
                        p.sync()
                        recorder.arm()
            r["state"] = "succeeded" if r["exit_code"] == 0 else "failed"
        except KeyboardInterrupt:
            if proc and proc.poll() is None:
                proc.terminate()
                proc.wait()
            r["state"] = "aborted"
            interrupted = True
        except (OSError, ValueError) as exc:
            r["state"] = "failed"
            gaps.append("launch or execution failed: " + type(exc).__name__)
        finally:
            if mirror:
                mirror.finish()
            if recorder:
                recorder.emit("runner", "finished", exit_code=r["exit_code"])
                recorder.flush(final=True)
                p.sync()
        for log in ["stdout", "stderr"]:
            f = Path(tmp) / log
            if f.exists():
                if f.stat().st_size > MAX:
                    gaps.append(log + ": truncated")
                with f.open("rb") as h:
                    r["logs"][log] = p.add(
                        "log", h.read(MAX), parent_ids, name=log, run=rid
                    ).id
        for f in sorted(dest.glob("*.json")):
            if not f.is_file() or f.is_symlink() or f.stat().st_size > MAX:
                gaps.append("invalid call record")
                continue
            try:
                item = read(f)
                if "gap" in item:
                    gaps.append("api capture incomplete")
                a = p.add(
                    "call",
                    canon(item),
                    parent_ids,
                    name=f.name,
                    run=rid,
                    access="restricted" if mode == "restricted" else "included",
                )
                r["calls"].append(a.id)
            except Exception:
                gaps.append("unreadable call")
        artifacts = p.docs("art")
        table = parse(p.raw(snap.digest))
        table.update(ins)
        for name, i in table.items():
            if name in outs or (inplace and scan[0]["files"][name]["kind"] != "code"):
                continue
            f = root / name
            try:
                if (
                    not f.is_file()
                    or not f.resolve().is_relative_to(root)
                    or f.stat().st_size > MAX
                    or sha(f.read_bytes()) != artifacts[i]["blob"]
                ):
                    gaps.append("working copy changed: " + name)
            except OSError:
                gaps.append("unreadable: " + name)
        for name in outs:
            f = root / name
            if (
                not f.is_file()
                or not f.resolve().is_relative_to(root)
                or f.is_symlink()
                or f.stat().st_size > MAX
            ):
                gaps.append("missing or oversized output: " + name)
                continue
            a = p.add(
                "output", f.read_bytes(), parent_ids + r["calls"], name=name, run=rid
            )
            r["outputs"][name] = a.id
            r["output_info"][name] = asdict(a)
        proof_error = None
        if proof_options:
            try:
                ensure(
                    r["exit_code"] == 0 and not gaps,
                    "Python failed or capture incomplete",
                )
                stdout = p.raw(artifacts[r["logs"]["stdout"]]["blob"])
                claim, proof = prove(r["print_spec"], source, pin, stdout, cli)
                r["print_proof"] = {
                    k: p.add(
                        "triton." + k, raw, [snap.id, r["logs"]["stdout"]], run=rid
                    ).id
                    for k, raw in (("claim", claim), ("proof", proof))
                }
            except Exception as exc:
                proof_error = exc
                r["state"] = "failed"
                gaps.append("print proof rejected: " + type(exc).__name__)
        r["ended"] = now()
        p._doc("run", rid, r)
        p.event("end", r, rid)
        prepared.unlink()
        p.sync()
    if interrupted:
        raise KeyboardInterrupt
    if proof_error:
        raise ValueError("no print proof: " + str(proof_error)) from proof_error
    return run_obj(r)
