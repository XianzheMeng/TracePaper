"""Per-run collectors and append-only, content-addressed timeline segments."""

import json
import os
import shutil
import sys
import threading
import time
from pathlib import Path
from .core import canon, check_hash, ensure, parse, safe, sha
from .probe import LIMIT_EVENTS, relative, sample, permitted, ignored


def event_order(event):
    # File system enumeration order is arbitrary when a process emits
    # several pieces of a print call within the same OS clock tick.
    return (event["ns"], event["order"], event.get("pid", 0), event.get("serial", 0))


class Collector:
    """A fresh instance per run. Only trusted application code creates collectors."""

    name = "custom"

    def start(self, ctx):
        pass

    def poll(self, ctx):
        pass

    def stop(self, ctx):
        pass


class Files(Collector):
    name = "files"

    def start(self, c):
        from watchdog.events import FileSystemEventHandler
        from watchdog.observers import Observer

        class Handler(FileSystemEventHandler):
            def on_any_event(self, e):
                if e.is_directory or e.event_type not in (
                    "created",
                    "modified",
                    "deleted",
                    "moved",
                    "closed",
                ):
                    return
                try:
                    if e.event_type in ("deleted", "moved"):
                        c.observe("delete", e.src_path)
                    if e.event_type != "deleted":
                        c.observe(
                            e.event_type,
                            e.dest_path if e.event_type == "moved" else e.src_path,
                        )
                except Exception:
                    c.gap("file notification failed")

        self.w = Observer()
        self.narrow = (
            c.plan
            and c.plan["options"]["scope"] != "project"
            and not c.plan["options"]["include"]
        )
        if self.narrow:
            for folder in sorted({(c.root / k).parent for k in c.current}):
                self.w.schedule(Handler(), str(folder), recursive=False)
        else:
            self.w.schedule(Handler(), str(c.root), recursive=True)
        self.w.start()

    def stop(self, c):
        self.w.stop()
        self.w.join()
        # Reconcile final state when the OS coalesced/dropped notifications.
        if self.narrow:
            for name in sorted(set(c.current) | c.touched):
                f = c.root / name
                if f.is_file() and c.key(f):
                    c.observe("final", f)
                else:
                    c.emit(self.name, "delete", path=name)
            return
        seen = set()
        for folder, dirs, names in os.walk(c.root):
            dirs[:] = [
                d
                for d in dirs
                if not ignored(
                    (Path(folder) / d).relative_to(c.root).as_posix(), c.patterns
                )
                and not (Path(folder) / d).is_symlink()
                and not getattr(Path(folder) / d, "is_junction", lambda: False)()
            ]
            for name in names:
                f = Path(folder) / name
                key = c.key(f)
                if key:
                    seen.add(key)
                    c.observe("final", f)
        for key in sorted(set(c.current) - seen):
            c.emit(self.name, "delete", path=key)
            c.current.pop(key, None)


class Python(Collector):
    name = "python"

    def start(self, c):
        self.starts = set()
        self.exits = set()
        self.spool = c.temp / "python"
        self.spool.mkdir()
        hook = c.temp / "hook"
        hook.mkdir()
        shutil.copyfile(Path(__file__).with_name("probe.py"), hook / "sitecustomize.py")
        if c.plan:
            (c.temp / "scope.json").write_bytes(canon(c.plan))
        c.env.update(
            TRACEPAPER_WORK=str(c.root),
            TRACEPAPER_SPOOL=str(self.spool),
            TRACEPAPER_EXCLUDE=json.dumps(c.patterns),
            PYTHONPATH=os.pathsep.join(
                filter(None, [str(hook), c.env.get("PYTHONPATH")])
            ),
        )

    def poll(self, c):
        for f in self.spool.glob("*.json"):
            try:
                ensure(
                    f.is_file() and not f.is_symlink() and f.stat().st_size < 65536,
                    "bad event",
                )
                e = parse(f.read_bytes())
                if "path" in e and (
                    ignored(e["path"], c.patterns)
                    or not permitted(e["path"], c.plan, True)
                ):
                    continue
                if "hash" in e:
                    h = check_hash(e.pop("hash"))
                    obj = self.spool / h
                    ensure(
                        not obj.is_symlink() and obj.resolve().parent == self.spool,
                        "bad version",
                    )
                    if h not in c.versions:
                        data = sample(obj)
                        ensure(sha(data) == h, "bad hash")
                        c.version(data)
                    e["version"] = c.versions[h]
                if e["op"] == "python.start":
                    self.starts.add(e["pid"])
                if e["op"] == "python.exit":
                    self.exits.add(e["pid"])
                c.emit(self.name, **e)
                f.unlink()
            except Exception:
                c.gap("invalid python observation")

    def stop(self, c):
        self.poll(c)
        if Path(c.argv[0]).name.lower().startswith("python") and not self.starts:
            c.gap("Python probe did not start")
        if self.starts - self.exits:
            c.gap("Python exit missing")


class Process(Collector):
    name = "process"

    def start(self, c):
        self.offsets = {"stdout": 0, "stderr": 0}

    def stop(self, c):
        self.poll(c)

    def poll(self, c):
        for name in ("stdout", "stderr"):
            f = c.temp / name
            if f.is_file():
                pos = self.offsets[name]
                size = f.stat().st_size
                if size > pos:
                    with f.open("rb") as source:
                        source.seek(pos)
                        data = source.read(1024 * 1024)
                    c.emit(
                        self.name,
                        "log.chunk",
                        stream=name,
                        offset=pos,
                        size=size,
                        version=c.version(data),
                    )
                    if size - pos > len(data):
                        c.gap("log chunk exceeds 1 MiB")
                    self.offsets[name] = size


class Recording:
    def __init__(self, p, r, root, env, argv, plugins, temp=None):
        self.project = p
        self.record = r
        self.root = root.resolve()
        self.temp = temp or self.root.parent
        self.plan = r.get("scope")
        self.env = env
        self.argv = argv
        self.patterns = (
            self.plan["options"]["exclude"] if self.plan else p.cfg["exclude"]
        )
        self.versions = {}
        self.lock = threading.RLock()
        self.pending = []
        self.count = 0
        self.active = []
        self.blocks = r["segments"] = []
        self.open_temp = None
        self.arm()
        self.plugins = (
            [Files(), Python(), Process()] if plugins is None else list(plugins)
        )
        names = [x.name for x in self.plugins]
        ensure(len(names) == len(set(names)), "duplicate collector name")
        r["collectors"] = names
        self.touched = set()
        self.current = {}
        if self.plan:
            self.current = {k: v["sha256"] for k, v in self.plan["files"].items()}
            return
        for folder, dirs, names in os.walk(self.root):
            for name in names:
                path = Path(folder) / name
                key = self.key(path)
                if key:
                    self.current[key] = sha(sample(path))

    def arm(self):
        self.challenge = self.project.challenge(self.record["id"], len(self.blocks))
        if self.challenge and self.record["platform_temp"]:
            self.open_temp = self.challenge

    def key(self, path):
        k = relative(self.root, path, self.patterns)
        return k if k and (permitted(k, self.plan) or k in self.touched) else None

    def gap(self, reason):
        with self.lock:
            if reason not in self.record["gaps"]:
                self.record["gaps"].append(reason)

    def emit(self, source, op, *, ns=None, **meta):
        if "path" in meta:
            safe(meta["path"])
            if op in ("write.intent", "read.intent", "exec", "compile"):
                self.touched.add(meta["path"])
            ensure(not self.project.ignored(meta["path"]), "ignored path")
        meta.setdefault("order", time.monotonic_ns())
        with self.lock:
            if self.count >= LIMIT_EVENTS:
                self.gap("event budget reached")
                return
            if "gap" in meta or op == "gap":
                self.gap(
                    source + ": " + meta.get("gap", meta.get("reason", "incomplete"))
                )
            self.pending.append(
                dict(source=source, op=op, ns=ns or time.time_ns(), **meta)
            )
            self.count += 1

    def version(self, data):
        h = sha(data)
        with self.lock:
            if h not in self.versions:
                self.versions[h] = self.project.add(
                    "version", data, run=self.record["id"]
                ).id
            return self.versions[h]

    def observe(self, op, path):
        key = self.key(path)
        if not key:
            return
        if self.count >= LIMIT_EVENTS:
            self.gap("event budget reached")
            return
        if op == "delete":
            self.current.pop(key, None)
            self.emit("files", op, path=key)
            return
        ns = time.time_ns()
        try:
            if (
                self.plan
                and (self.root / key).stat().st_size
                > self.plan["options"]["limit_mb"] * 1024**2
            ):
                raise ValueError("capture size limit")
            data = sample(self.root / key)
            h = sha(data)
            if (
                self.current.get(key) == h
                and op not in ("created", "moved")
                and not (op == "final" and key in self.touched)
            ):
                return
            self.current[key] = h
            self.emit("files", op, ns=ns, path=key, version=self.version(data))
        except (OSError, ValueError):
            self.emit(
                "files",
                "unavailable",
                ns=ns,
                path=key,
                gap="transient version unavailable",
            )

    def start(self):
        for plugin in self.plugins:
            try:
                plugin.start(self)
                self.active.append(plugin)
            except Exception as exc:
                self.gap(plugin.name + " unavailable: " + type(exc).__name__)
        self.emit("runner", "launch", program=Path(self.argv[0]).name)
        return self.argv

    def flush(self, final=False):
        for plugin in reversed(self.active):
            try:
                plugin.stop(self) if final else plugin.poll(self)
            except Exception as exc:
                self.gap(plugin.name + " collector failed: " + type(exc).__name__)
        with self.lock:
            entries, self.pending = self.pending, []
        entries.sort(key=event_order)
        parents = sorted({e["version"] for e in entries if "version" in e})
        rid = self.record["id"]
        block = self.project.add(
            "segment",
            canon(entries),
            parents,
            run=rid,
            position=len(self.blocks),
            previous=self.blocks[-1] if self.blocks else None,
            challenge=self.challenge,
            temp_id=self.open_temp,
        )
        self.blocks.append(block.id)
        from .core import MAX, b64, digest, temp_content

        link = dict(
            position=len(self.blocks) - 1,
            previous=digest(self.blocks[-2]) if len(self.blocks) > 1 else None,
            challenge=self.challenge,
        )
        payload = None
        if self.record["platform_temp"] and self.open_temp:
            arts = self.project.docs("art")
            if (
                len(canon(entries))
                + sum(
                    (self.project.home / "objects" / arts[i]["blob"]).stat().st_size
                    for i in parents
                )
                < MAX // 2
            ):
                versions = {i: b64(self.project.raw(arts[i]["blob"])) for i in parents}
                payload = temp_content(
                    block.id, arts[block.id], canon(entries), versions
                )
                link["content"] = sha(payload)
                if not self.challenge:
                    link["append"] = self.open_temp
            else:
                self.gap("TEMP exceeds envelope budget")
        self.project.event("segment", block.id, rid, link=link, payload=payload)
