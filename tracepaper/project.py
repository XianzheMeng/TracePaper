from __future__ import annotations

import contextlib
import csv
import fnmatch
import io
import os
import sqlite3
import threading
import time
from pathlib import Path

import requests
from filelock import FileLock
from nacl.secret import SecretBox
from nacl.signing import SigningKey

from .core import (
    MAX,
    ZERO,
    Bundle,
    Run,
    Sync,
    artifact,
    b64,
    canon,
    check_hash,
    claim_obj,
    digest,
    ensure,
    now,
    parse,
    read,
    refid,
    run_obj,
    safe,
    save,
    seal,
    sha,
    sign,
    trust_dict,
    uid,
    un64,
    verify_batch,
    verify_temp,
    write,
)


def rows(raw, key):
    data = list(
        csv.DictReader(io.StringIO(raw.decode("utf-8-sig"), newline=""), strict=True)
    )
    ensure(
        data
        and all(
            key in r and r[key] and None not in r and None not in r.values()
            for r in data
        ),
        "bad CSV",
    )
    by = {r[key]: r for r in data}
    ensure(len(by) == len(data), "duplicate id")
    return by


def delta(a, b):
    return {
        "added": sorted(b.keys() - a.keys()),
        "removed": sorted(a.keys() - b.keys()),
        "changed": {
            k: [a[k], b[k]] for k in sorted(a.keys() & b.keys()) if a[k] != b[k]
        },
    }


def ancestors(start, items):
    out = {}
    todo = list(start)
    while todo:
        i = todo.pop()
        if i not in out:
            out[i] = items[i]
            todo += items[i]["parents"]
    return out


def tree_refs(r):
    return [
        r["snapshot"],
        *r["inputs"].values(),
        *r["outputs"].values(),
        *r["calls"],
        *r["logs"].values(),
        *r.get("segments", []),
        *r.get("print_proof", {}).values(),
    ]


def init(root, *, name, trust=None):
    base = Path(root).resolve()
    folder = base / ".tracepaper"
    folder.mkdir(mode=0o700, parents=True, exist_ok=False)
    save(
        folder / "config",
        dict(
            name=name,
            id=uid("project"),
            stream=uid("stream"),
            api="off",
            exclude=[],
            interval=5,
            trust=trust_dict(trust),
        ),
    )
    save(
        folder / "keys",
        dict(device=b64(bytes(SigningKey.generate())), storage=b64(os.urandom(32))),
    )
    return Project(root)


def open_project(root):
    return Project(root)


class Project:
    def __init__(self, root):
        self.root = Path(root).resolve()
        self.home = self.root / ".tracepaper"
        self.cfg = read(self.home / "config")
        self.id = self.cfg["id"]
        self.stream = self.cfg["stream"]
        keys = read(self.home / "keys")
        self.sk = SigningKey(un64(keys["device"]))
        self.box = SecretBox(un64(keys["storage"]))
        self.public = b64(bytes(self.sk.verify_key))
        self.session = None
        self.observer = None
        self.worker = None
        self.dirty = threading.Event()
        self.stopped = threading.Event()
        with self.db() as d:
            d.executescript("""CREATE TABLE IF NOT EXISTS events(n INTEGER PRIMARY KEY,hash TEXT,kind TEXT,run TEXT,packet BLOB,mode TEXT,receipt TEXT);
             CREATE TABLE IF NOT EXISTS docs(k TEXT,id TEXT PRIMARY KEY,data BLOB);
             CREATE TABLE IF NOT EXISTS drafts(n INTEGER PRIMARY KEY,payload BLOB);
             CREATE TABLE IF NOT EXISTS gaps(t TEXT,info TEXT);""")

    @contextlib.contextmanager
    def db(self):
        d = sqlite3.connect(self.home / "store.db", timeout=15)
        try:
            with d:
                yield d
        finally:
            d.close()

    def gap(self, msg):
        with self.db() as d:
            d.execute("INSERT INTO gaps VALUES(?,?)", (now(), msg))

    def setcfg(self, **kw):
        self.cfg = read(self.home / "config")
        self.cfg.update(kw)
        save(self.home / "config", self.cfg, replace=True)

    def attach(self, s, remote_id=None):
        old = self.cfg.get("trust")
        ensure(not old or old == s.trust, "untrusted server key change")
        if remote_id and remote_id != self.id:
            with self.db() as d:
                ensure(
                    not d.execute("SELECT 1 FROM events").fetchone(),
                    "join another project before recording",
                )
            self.id = remote_id
        self.setcfg(id=self.id, trust=s.trust, server=s.server)
        self.session = s

    def challenge(self, rid, position):
        with self.db() as d:
            row = d.execute(
                "SELECT receipt FROM events WHERE run=? AND kind IN ('start','segment') ORDER BY n DESC LIMIT 1",
                (rid,),
            ).fetchone()
        if not row or not row[0]:
            return None
        receipt = parse(row[0])
        header = verify_batch(receipt, self.cfg["trust"])
        ensure(
            header["stream"] == self.stream
            and header["run"] == rid
            and (header.get("link", {}).get("position", -1) + 1) == position,
            "wrong receipt predecessor",
        )
        return receipt["record"]["body"]["next"]

    def event(self, kind, data, run=None, link=None, payload=None):
        with self.db() as d:
            d.execute("BEGIN IMMEDIATE")
            last = d.execute(
                "SELECT n,hash FROM events ORDER BY n DESC LIMIT 1"
            ).fetchone() or (0, ZERO)
            ev = sign(
                self.sk,
                "device",
                dict(
                    project=self.id,
                    stream=self.stream,
                    seq=last[0] + 1,
                    prev=last[1],
                    kind=kind,
                    run=run,
                    digest=digest(data),
                    observed_at=now(),
                    **({"link": link} if link is not None else {}),
                ),
            )
            trust = read(self.home / "config")["trust"]
            packet = (
                seal(trust["box"], canon(ev)) if trust else self.box.encrypt(canon(ev))
            )
            d.execute(
                "INSERT INTO events VALUES(?,?,?,?,?,?,NULL)",
                (
                    last[0] + 1,
                    digest(ev),
                    kind,
                    run,
                    packet,
                    "platform" if trust else "local",
                ),
            )

            if payload is not None:
                d.execute(
                    "INSERT INTO drafts VALUES(?,?)",
                    (last[0] + 1, seal(trust["box"], payload)),
                )

    def drafts(self, run):
        """Count opaque, unacknowledged frames for this run in the local store."""
        with self.db() as d:
            return d.execute(
                "SELECT count(*) FROM drafts JOIN events USING(n) WHERE events.run=?",
                (refid(run),),
            ).fetchone()[0]

    def temp_files(self, run):
        with self.db() as d:
            rows = d.execute(
                "SELECT n,receipt FROM events WHERE run=? AND kind='segment' AND receipt IS NOT NULL ORDER BY n",
                (refid(run),),
            ).fetchall()
        for n, raw in rows:
            receipt = parse(raw)
            if "ciphertext" in receipt["record"]["body"]:
                path = self.home / "sealed" / f"{n}.temp"
                verify_temp(path.read_bytes(), receipt, self.cfg["trust"])
                yield path, receipt

    def status(self):
        with self.db() as d:
            n, k = d.execute("SELECT count(*),count(receipt) FROM events").fetchone()
            gaps = [
                r[0]
                for r in d.execute(
                    "SELECT info FROM gaps ORDER BY rowid DESC LIMIT 100"
                )
            ]
        return Sync(
            k, n - k, tuple(x for x in gaps if x.startswith("conflict")), tuple(gaps)
        )

    def sync(self, *, retry=True):
        if not self.session:
            return self.status()
        s = self.session
        with FileLock(str(self.home / "sync.lock"), timeout=60):
            try:
                s.register(self)
                with self.db() as d:
                    pending = d.execute(
                        "SELECT n,hash,packet,mode FROM events WHERE receipt IS NULL ORDER BY n"
                    ).fetchall()
                    for n, h, packet, mode in pending:
                        if mode == "local":
                            packet = seal(s.trust["box"], self.box.decrypt(packet))
                            d.execute(
                                "UPDATE events SET mode='platform',packet=? WHERE n=?",
                                (packet, n),
                            )
                            d.commit()
                        draft = d.execute(
                            "SELECT payload FROM drafts WHERE n=?", (n,)
                        ).fetchone()
                        payload = dict(sealed=b64(packet))
                        if draft:
                            payload["temp"] = b64(draft[0])
                        r = s.request("POST", f"streams/{self.stream}/batches", payload)
                        header = verify_batch(r, s.trust)
                        ensure(
                            header["seq"] == n
                            and header["stream"] == self.stream
                            and header["project"] == self.id
                            and digest(r["record"]["body"]["event"]) == h,
                            "witness mismatch",
                        )
                        if draft:
                            vault = f"streams/{self.stream}/temp/{n}"
                            cipher = un64(s.request("GET", vault)["ciphertext"])
                            verify_temp(cipher, r, s.trust)
                            write(
                                self.home / "sealed" / f"{n}.temp", cipher, replace=True
                            )
                            d.execute("DELETE FROM drafts WHERE n=?", (n,))
                        d.execute(
                            "UPDATE events SET receipt=? WHERE n=?",
                            (canon(r).decode(), n),
                        )
                        d.commit()
                        if draft:
                            s.request("DELETE", vault, dict(ciphertext=sha(cipher)))
            except requests.RequestException:
                self.gap("offline: pending upload")
                if not retry:
                    raise
            except Exception as e:
                self.gap("conflict: " + type(e).__name__)
                if not retry:
                    raise
        return self.status()

    def _doc(self, k, i, x):
        with self.db() as d:
            d.execute(
                "INSERT OR IGNORE INTO docs VALUES(?,?,?)",
                (k, i, self.box.encrypt(canon(x))),
            )

    def docs(self, k):
        with self.db() as d:
            return {
                i: parse(self.box.decrypt(x))
                for i, x in d.execute(
                    "SELECT id,data FROM docs WHERE k=? ORDER BY rowid", (k,)
                )
            }

    def raw(self, h):
        data = self.box.decrypt((self.home / "objects" / check_hash(h)).read_bytes())
        ensure(sha(data) == h, "object modified")
        return data

    def add(self, kind, raw, parents=(), **meta):
        h = sha(raw)
        obj = self.home / "objects" / h
        if not obj.exists():
            try:
                write(obj, self.box.encrypt(raw))
            except FileExistsError:
                pass
        a = dict(kind=kind, blob=h, parents=[refid(x) for x in parents], **meta)
        i = digest(a)
        self._doc("art", i, a)
        return artifact(a)

    def load(self, path):
        f = self.root / path
        ensure(
            f.resolve().is_relative_to(self.root)
            and not f.resolve().is_relative_to(self.home)
            and not f.is_symlink()
            and f.is_file(),
            "outside project or not regular file",
        )
        safe(f.resolve().relative_to(self.root).as_posix())
        for _ in range(2):
            st = f.stat()
            ensure(st.st_size < MAX, "file exceeds limit")
            data = f.read_bytes()
            if f.stat().st_mtime_ns == st.st_mtime_ns and len(data) == st.st_size:
                return data
        raise ValueError("file changing during capture")

    def dataset(self, path, *, name, key, parents=(), reference=None):
        raw = self.load(path)
        count = len(rows(raw, key))
        a = self.add(
            "dataset",
            raw,
            parents,
            name=name,
            key=key,
            count=count,
            reference=reference,
        )
        self.event("data", a.id)
        return a

    def model(self, path, *, name, parents=()):
        a = self.add("model", self.load(path), parents, name=name)
        self.event("data", a.id)
        return a

    def diff(self, before, after, *, key=None):
        arts = self.docs("art")

        def content(v):
            if isinstance(v, Run):
                v = v.snapshot
            elif isinstance(v, str) and v.startswith("run_"):
                v = self.docs("run")[v]["snapshot"]
            return self.raw(arts[refid(v)]["blob"])

        a, b = content(before), content(after)
        return delta(rows(a, key), rows(b, key)) if key else delta(parse(a), parse(b))

    def ignored(self, path):
        from .probe import ignored

        return ignored(path, self.cfg["exclude"])

    def snapshot(self, *, note=""):
        ignore = self.root / ".traceignore"
        if ignore.is_file() and not ignore.is_symlink():
            patterns = [
                l.strip()
                for l in ignore.read_text("utf-8-sig").splitlines()
                if l.strip() and not l.startswith("#")
            ]
            self.cfg["exclude"] = sorted(set(self.cfg["exclude"]) | set(patterns))
        files = {}
        for folder, dirs, names in os.walk(
            self.root, onerror=lambda e: (_ for _ in ()).throw(e)
        ):
            base = Path(folder)

            def rel(n):
                return (base / n).relative_to(self.root).as_posix()

            dirs[:] = sorted(
                n
                for n in dirs
                if not self.ignored(rel(n))
                and not (base / n).is_symlink()
                and not getattr(os.path, "isjunction", lambda x: False)(base / n)
            )
            for name in sorted(names):
                key = rel(name)
                if self.ignored(key) or (base / name).is_symlink():
                    continue
                files[key] = self.add("file", self.load(key), name=key).id
        a = self.add(
            "snapshot",
            canon(files),
            sorted(files.values()),
            note=note,
            exclude=self.cfg["exclude"],
        )
        self.event("snapshot", a.id)
        return a

    def start(self, *, interval_s=5, exclude=(), api="off"):
        from watchdog.events import FileSystemEventHandler
        from watchdog.observers import Observer

        ensure(
            not self.observer
            and interval_s >= 1
            and api in ["off", "metadata", "redacted", "restricted"],
            "bad settings",
        )
        ignore = self.root / ".traceignore"
        patterns = (
            [
                l.strip()
                for l in ignore.read_text("utf8").splitlines()
                if l.strip() and not l.startswith("#")
            ]
            if ignore.is_file() and not ignore.is_symlink()
            else []
        )
        self.setcfg(interval=interval_s, api=api, exclude=list(exclude) + patterns)
        proj = self

        class Events(FileSystemEventHandler):
            def on_any_event(self, e):
                if e.event_type not in ("created", "modified", "deleted", "moved") or (
                    e.is_directory and e.event_type == "modified"
                ):
                    return
                for name in (
                    e.src_path,
                    e.dest_path if e.event_type == "moved" else "",
                ):
                    if name and not proj.ignored(
                        Path(name).relative_to(proj.root).as_posix()
                    ):
                        proj.dirty.set()

        self.stopped.clear()
        self.observer = Observer()
        self.observer.schedule(Events(), str(self.root), recursive=True)
        self.observer.start()
        try:
            self.snapshot(note="baseline")
        except BaseException:
            self.stop(flush=False)
            raise

        def watch():
            nxt = time.monotonic() + interval_s
            rescan = time.monotonic() + 60
            while not self.stopped.wait(0.25):
                try:
                    if self.dirty.is_set() or time.monotonic() >= rescan:
                        self.dirty.clear()
                        self.snapshot(note="watch")
                        rescan = time.monotonic() + 60
                    if time.monotonic() >= nxt:
                        self.event("tick", {"time": now()})
                        self.sync()
                        nxt = time.monotonic() + interval_s
                except Exception as e:
                    self.gap("watch: " + type(e).__name__)

        self.worker = threading.Thread(target=watch, daemon=True)
        self.worker.start()

    def stop(self, *, flush=True):
        self.stopped.set()
        if self.observer:
            self.observer.stop()
            self.observer.join()
            self.observer = None
        if self.worker:
            self.worker.join()
        if flush:
            if self.dirty.is_set():
                self.snapshot(note="stop")
            return self.sync()
        return self.status()

    def history(self, *, limit=50):
        return [run_obj(r) for r in reversed(list(self.docs("run").values()))][:limit]

    def calls(self, run):
        a = self.docs("art")
        return [artifact(a[i]) for i in self.docs("run")[refid(run)]["calls"]]

    def lineage(self, item):
        arts = self.docs("art")
        if refid(item) in arts:
            ids = [refid(item)]
        else:
            c = self.docs("claim")[refid(item)]
            records = self.docs("run")
            ids = [i for rid in c["runs"] for i in tree_refs(records[rid])]
        return [artifact(a) for a in ancestors(ids, arts).values()]

    def _materialize(self, r, target, *, results=False):
        a = self.docs("art")
        files = parse(self.raw(a[r["snapshot"]]["blob"]))
        files.update(r["inputs"])
        for f in r["expected"]:
            files.pop(f, None)
        if results:
            files.update(r["outputs"])
        for name, i in files.items():
            file = write(target / safe(name), self.raw(a[i]["blob"]))
            if not results and os.name != "nt":
                file.chmod(0o444)

    def restore(self, run, *, into):
        root = Path(into).resolve()
        root.mkdir(parents=True, exist_ok=False)
        self._materialize(self.docs("run")[refid(run)], root, results=True)
        return root

    def scan(self, entry="main.py", **settings):
        from .scope import scan

        return scan(self, entry, **settings)

    def main(self, args=(), *, stdin=(), out=None, submit=False):
        from .scope import launch

        return launch(self, args, stdin=stdin, out=out, submit=submit)

    def run(
        self,
        command,
        *,
        inputs=None,
        outputs=(),
        seed=None,
        api=None,
        collectors=None,
        platform_temp=False,
    ):
        from .runner import execute

        return execute(
            self, command, inputs or {}, outputs, seed, api, collectors, platform_temp
        )

    def run_proven(
        self, entry, *, stdin=(), cli=None, on_authorized=None, platform_temp=False
    ):
        """Run the restricted print profile, failing closed without an online start."""
        from .printproof import command, cli_path
        from .runner import execute
        from .recording import Files, Process

        ensure(self.session, "connect the witness before requesting authorization")
        return execute(
            self,
            command(entry),
            {},
            [],
            None,
            "off",
            [Files(), Process()],
            platform_temp,
            proof_options=(list(stdin), cli_path(cli), on_authorized),
        )

    def start_pin(self, run):
        rid = refid(run)
        with self.db() as d:
            row = d.execute(
                "SELECT receipt FROM events WHERE run=? AND kind='start'", (rid,)
            ).fetchone()
        ensure(row and row[0], "no signed start receipt")
        receipt = parse(row[0])
        h = verify_batch(receipt, self.cfg["trust"])
        ensure(
            h["stream"] == self.stream and h["run"] == rid and h["kind"] == "start",
            "wrong authorization",
        )
        return digest(receipt)

    def bind(
        self,
        *,
        location="Experiment",
        statement="Execution record",
        runs,
        field="",
        rule="record@1",
        value="",
        reference=None,
        previous=None,
    ):
        ids = [refid(r) for r in runs]
        ensure(
            ids
            and len(ids) == len(set(ids))
            and all(i in self.docs("run") for i in ids),
            "invalid runs",
        )
        prior = self.docs("claim")[refid(previous)] if previous else None
        c = dict(
            id=uid("claim"),
            location=location,
            statement=statement,
            runs=ids,
            field=field,
            rule=rule,
            value=str(value),
            reference=reference,
            previous=refid(previous) if previous else None,
            revision=prior["revision"] + 1 if prior else 1,
        )
        self._doc("claim", c["id"], c)
        self.event("claim", c)
        return claim_obj(c)

    def _bundle(self, claims, anonymous, include_data):
        from .review import build

        return build(self, claims, anonymous, include_data)

    def audit(self, claims, *, scopes):
        from .review import Review

        b = self._bundle(claims, True, True)
        return Review(b, trust=self.cfg["trust"]).verify(
            trust=self.cfg["trust"], scopes=scopes
        )

    def export(
        self, path, *, claims=None, runs=None, anonymous=True, include_data=True
    ):
        ensure(bool(claims) != bool(runs), "select either claims or runs")
        if runs:
            claims = [self.bind(runs=runs)]
        self.sync()
        b = self._bundle(claims, anonymous, include_data)
        raw = canon(b)
        ensure(len(raw) < MAX - 4096, "bundle too large, narrow scope or omit data")
        return Bundle(
            write(path, raw), digest(b["manifest"]), tuple(b["manifest"]["missing"])
        )
