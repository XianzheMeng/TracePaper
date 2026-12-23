"""Standard-library only. Loaded as sitecustomize solely in a tracked command."""

import atexit
import fnmatch
import hashlib
import json
import os
import stat
import sys
import threading
import time
from pathlib import Path

LIMIT = 48 * 1024 * 1024
LIMIT_EVENTS = 12000


def match_path(key, globs):
    return any(
        fnmatch.fnmatch(key, g)
        or (g.startswith("**/") and fnmatch.fnmatch(key, g[3:]))
        or key.startswith(g.rstrip("/") + "/")
        for g in globs
    )


def permitted(key, plan, dynamic=False):
    if not plan:
        return True
    opts = plan["options"]
    return (
        key in plan["files"]
        or opts["scope"] == "project"
        or (dynamic and opts["scope"] == "related")
        or match_path(key, opts["include"])
    )


def ignored(path, patterns):
    parts = path.lower().split("/")
    name = parts[-1]
    return (
        bool(
            set(parts)
            & {
                ".tracepaper",
                ".venv",
                ".git",
                ".ssh",
                "__pycache__",
                "node_modules",
                ".pytest_cache",
                ".mypy_cache",
                ".ruff_cache",
                "venv",
                ".aws",
                ".gnupg",
                ".kube",
                ".azure",
            }
        )
        or name
        in {
            "keys",
            "registry.db",
            "registry.db-wal",
            "registry.db-shm",
            "store.db",
            "trust.json",
            ".traceignore",
            "private.json",
            "credentials.json",
            "id_rsa",
            "id_dsa",
            "id_ecdsa",
            "secrets.json",
            "secrets.toml",
            "secrets.yaml",
            "secrets.yml",
            "service-account.json",
            "token.json",
            "auth.json",
            "password.txt",
            "credentials",
            "id_ed25519",
            ".netrc",
            ".pypirc",
            ".npmrc",
        }
        or name.startswith(".env")
        or name.startswith("id_")
        and name.endswith(".pub")
        or name.endswith(
            (".temp", ".pem", ".key", ".token", ".trace", ".p12", ".pyc", ".part")
        )
        or any(
            match_path("/".join(path.split("/")[:n]), [p])
            for p in patterns
            for n in range(1, len(parts) + 1)
        )
    )


def relative(root, name, patterns):
    if not isinstance(name, (str, bytes, os.PathLike)):
        return None
    if os.fsdecode(name).startswith("<"):
        return None
    path = Path(os.path.abspath(os.fsdecode(name)))
    if not path.is_relative_to(root) or path == root:
        return None
    key = path.relative_to(root).as_posix()
    if ignored(key, patterns):
        return None
    if path.is_symlink() or path.resolve() != path:
        return None
    return key


def sample(path):
    st = path.stat()
    if not stat.S_ISREG(st.st_mode) or st.st_size >= LIMIT:
        raise ValueError("outside capture limits")
    with path.open("rb") as f:
        data = f.read(LIMIT)
        after = os.fstat(f.fileno())
    if (st.st_mtime_ns, st.st_ino, st.st_size) != (
        after.st_mtime_ns,
        after.st_ino,
        len(data),
    ):
        raise ValueError("unstable file")
    return data


def install():
    spool = Path(os.environ["TRACEPAPER_SPOOL"])
    root = Path(os.environ["TRACEPAPER_WORK"])
    patterns = json.loads(os.environ["TRACEPAPER_EXCLUDE"])
    tls = threading.local()
    plan = (
        json.loads((spool.parent / "scope.json").read_text("utf8"))
        if (spool.parent / "scope.json").is_file()
        else None
    )
    opts = plan["options"] if plan else {}
    level = opts.get("level", "process")
    limit = opts.get("limit_mb", 48) * 1024**2

    def selected(name):
        k = relative(root, name, patterns)
        return k if k and permitted(k, plan, True) else None

    counter = 0
    cache = {}

    def emit(op, key=None, source=None, **extra):
        nonlocal counter
        if counter > LIMIT_EVENTS:
            return
        if counter == LIMIT_EVENTS:
            op, key, source, extra = "gap", None, None, {"reason": "python event limit"}
        counter += 1
        serial = counter
        ns = time.time_ns()
        e = dict(
            ns=ns,
            order=time.perf_counter_ns(),
            serial=serial,
            pid=os.getpid(),
            ppid=os.getppid(),
            op=op,
            **extra,
        )
        if key:
            e["path"] = key
            try:
                path = root / key
                if source is not None:
                    data = source.encode() if isinstance(source, str) else bytes(source)
                    if len(data) >= LIMIT or len(data) > limit:
                        raise ValueError()
                else:
                    st = path.stat()
                    if st.st_size > limit:
                        raise ValueError("capture limit")
                    signature = (st.st_ino, st.st_mtime_ns, st.st_size, st.st_ctime_ns)
                    if key in cache and cache[key][0] == signature:
                        e["hash"] = cache[key][1]
                    else:
                        data = sample(path)
                if "hash" not in e:
                    h = hashlib.sha256(data).hexdigest()
                    obj = spool / h
                    if not obj.exists():
                        tmp = spool / (os.urandom(12).hex() + ".part")
                        tmp.write_bytes(data)
                        os.replace(tmp, obj)
                    e["hash"] = h
                    if source is None:
                        cache[key] = (signature, h)
            except FileNotFoundError:
                e["missing"] = True
            except (OSError, ValueError, TypeError):
                e["gap"] = "version unavailable"
        temp = spool / (os.urandom(12).hex() + ".part")
        temp.write_text(json.dumps(e), encoding="utf8")
        os.replace(temp, temp.with_suffix(".json"))

    def audit(event, args):
        if event not in {
            "open",
            "exec",
            "compile",
            "subprocess.Popen",
            "os.system",
            "os.fork",
            "socket.connect",
            "os.exec",
            "os.posix_spawn",
        } or getattr(tls, "busy", False):
            return
        tls.busy = True
        try:
            if event == "open":
                key = selected(args[0])
                if key and not (root / key).is_dir():
                    flags = args[2] or 0
                    emit(
                        "write.intent"
                        if flags & (os.O_CREAT | os.O_TRUNC | os.O_WRONLY | os.O_RDWR)
                        else "read.intent",
                        key,
                    )
            elif event == "exec":
                key = selected(args[0].co_filename)
                if key:
                    emit(
                        "exec",
                        key,
                        bytecode=hashlib.sha256(args[0].co_code).hexdigest(),
                    )
            elif event == "compile":
                key = selected(args[1])
                if key and isinstance(args[0], (str, bytes)):
                    emit("compile", key, args[0])
            elif event == "socket.connect":
                emit("connect.intent", family=str(args[0].family))
            else:
                emit(
                    "spawn.intent",
                    method=event,
                    program=os.path.basename(os.fsdecode(args[0]))
                    if event not in {"os.fork", "os.system"}
                    and isinstance(args[0], (str, bytes))
                    else None,
                )
        except Exception:
            try:
                emit("gap", reason="python observation failed")
            except Exception:
                pass
        finally:
            tls.busy = False

    emit(
        "python.start",
        interpreter=sys.version.split()[0],
        program=os.path.basename(sys.executable),
    )
    atexit.register(emit, "python.exit")
    sys.addaudithook(audit)
    if plan:

        class Console:
            # Metadata supplements the unmodified redirected stdout/stderr files.
            def __init__(self, stream, name):
                self.stream, self.name = stream, name

            def __getattr__(self, key):
                return getattr(self.stream, key)

            def write(self, value):
                n = self.stream.write(value)
                if not value or getattr(tls, "busy", False) or counter > LIMIT_EVENTS:
                    return n
                tls.busy = True
                try:
                    f = sys._getframe(1)
                    key = selected(f.f_code.co_filename)
                    if key:
                        emit(
                            "console.write",
                            path=key,
                            line=f.f_lineno,
                            function=f.f_code.co_qualname,
                            stream=self.name,
                            text=value[:2048],
                            truncated=len(value) > 2048,
                        )
                except Exception:
                    pass
                finally:
                    tls.busy = False
                return n

        if sys.stdout is not None:
            sys.stdout = Console(sys.stdout, "stdout")
        if sys.stderr is not None:
            sys.stderr = Console(sys.stderr, "stderr")
    if level in ("function", "line"):
        mapping = {}
        ranges = [(int(v.split("-")[0]), int(v.split("-")[-1])) for v in opts["lines"]]

        def tracer(frame, event, arg):
            if (
                event not in ("call", "return", "line")
                or getattr(tls, "busy", False)
                or counter > LIMIT_EVENTS
            ):
                return None
            tls.busy = True
            try:
                filename = frame.f_code.co_filename
                if filename not in mapping:
                    name = selected(filename)
                    if name and opts["focus"] and not match_path(name, opts["focus"]):
                        name = None
                    mapping[filename] = name
                name = mapping[filename]
                if not name:
                    return None
                if opts["functions"] and not any(
                    fnmatch.fnmatchcase(frame.f_code.co_qualname, x)
                    or fnmatch.fnmatchcase(frame.f_code.co_name, x)
                    for x in opts["functions"]
                ):
                    return None
                if ranges and (
                    event != "line"
                    or not any(a <= frame.f_lineno <= b for a, b in ranges)
                ):
                    return tracer
                if level == "function":
                    frame.f_trace_lines = False
                emit(
                    "py." + event,
                    path=name,
                    line=frame.f_lineno,
                    function=frame.f_code.co_qualname,
                )
                return tracer
            except Exception:
                return None
            finally:
                tls.busy = False

        threading.settrace(tracer)
        sys.settrace(tracer)


if __name__ == "sitecustomize" and os.getenv("TRACEPAPER_SPOOL"):
    install()
