"""Project-scoped discovery and launch. Scanning only reads files and parses syntax."""

from __future__ import annotations
import ast
import os
import sys
from collections import Counter
from pathlib import Path
from dataclasses import dataclass
from .core import ensure, read, save, safe, sha, canon, MAX
from .probe import ignored, relative, match_path, sample

SCOPES = ("entry", "related", "project")
LEVELS = ("summary", "files", "process", "function", "line", "proof")
DATA_CALLS = {
    "open",
    "Path",
    "load",
    "loadtxt",
    "read_csv",
    "read_json",
    "read_table",
    "read_parquet",
    "read_excel",
    "read_pickle",
    "imread",
    "load_state_dict_from_url",
    "from_pretrained",
    "read_text",
    "read_bytes",
    "load_dataset",
    "run",
    "Popen",
    "check_output",
    "check_call",
}


def patterns(seq):
    if isinstance(seq, str):
        seq = [seq]
    ensure(isinstance(seq, (list, tuple)), "expected paths or patterns")
    for s in seq:
        ensure(
            isinstance(s, str)
            and s
            and not Path(s).is_absolute()
            and not set(s.split("/")) & {"", ".", ".."}
            and "\\" not in s
            and ":" not in s,
            "use relative paths and forward slashes",
        )
    return sorted(set(seq))


def options(
    entry="main.py",
    *,
    scope="related",
    level="process",
    include=(),
    exclude=(),
    focus=(),
    functions=(),
    lines=(),
    interval_s=5,
    limit_mb=16,
    linux=False,
    api="off",
    platform_temp=False,
):
    ensure(scope in SCOPES and level in LEVELS, "invalid scope or level")
    ensure(
        type(interval_s) is int
        and interval_s > 0
        and type(limit_mb) is int
        and 1 <= limit_mb <= 32,
        "invalid interval or size",
    )
    ensure(api in ("off", "metadata", "redacted", "restricted"), "unknown API mode")
    ensure(
        not linux or level in ("process", "function", "line"),
        "Linux tracing requires process or finer",
    )
    ensure(
        not focus or level in ("function", "line"),
        "focus requires function or line level",
    )
    if isinstance(functions, str):
        functions = [functions]
    if isinstance(lines, str):
        lines = [lines]
    ensure(
        not functions or level in ("function", "line"),
        "functions need function or line level",
    )
    ensure(not lines or level == "line", "line ranges need line level")
    import re

    ensure(
        all(isinstance(x, str) and x and len(x) < 200 for x in functions),
        "invalid function filter",
    )
    for x in lines:
        ensure(
            isinstance(x, str)
            and re.fullmatch(r"[1-9][0-9]{0,7}(-[1-9][0-9]{0,7})?", x)
            and int(x.split("-")[0]) <= int(x.split("-")[-1]),
            "use lines like 4 or 8-20",
        )
    ensure(level != "proof" or api == "off", "proof profile has no API support")
    ensure(
        type(linux) is bool and type(platform_temp) is bool, "invalid recording flags"
    )
    entry = safe(Path(entry).as_posix())
    ensure(
        entry.endswith(".py") and not entry.startswith("-"),
        "expected relative Python entry",
    )
    return dict(
        entry=entry,
        scope=scope,
        level=level,
        include=patterns(include),
        exclude=patterns(exclude),
        focus=patterns(focus),
        functions=sorted(set(functions)),
        lines=sorted(set(lines)),
        interval_s=interval_s,
        limit_mb=limit_mb,
        linux=linux,
        api=api,
        platform_temp=platform_temp,
    )


def effective(p, opt):
    opt = options(**opt)
    rules = set(opt["exclude"]) | set(p.cfg["exclude"])
    f = p.root / ".traceignore"
    if f.is_file() and not f.is_symlink():
        rules.update(
            x.strip()
            for x in f.read_text("utf-8-sig").splitlines()
            if x.strip() and not x.lstrip().startswith("#")
        )
    opt["exclude"] = sorted(rules)
    return opt


def category(path):
    ext = Path(path).suffix.lower()
    if ext in (".py", ".pyi", ".sh", ".ipynb", ".cu", ".cpp", ".c", ".h", ".rs"):
        return "code"
    if ext in (
        ".toml",
        ".yaml",
        ".yml",
        ".ini",
        ".cfg",
        ".json",
        ".lock",
    ) or path.endswith("requirements.txt"):
        return "config"
    if ext in (".pt", ".pth", ".onnx", ".safetensors", ".ckpt"):
        return "model"
    return "data"


def scan_files(p, requested, *, capture=False):
    opts = effective(p, requested)
    root = p.root
    entry = opts["entry"]
    excluded = opts["exclude"]
    limit = opts["limit_mb"] * 1024**2
    records = {}
    stored = {}
    skipped = Counter()
    external = set()
    symbols = {}
    print_sites = {}
    warnings = set()
    queue = [(entry, "entry")]
    visited = set()
    included = set()
    total = 0
    if opts["scope"] == "project" or opts["include"]:
        for folder, dirs, names in os.walk(
            root, onerror=lambda e: (_ for _ in ()).throw(e)
        ):
            base = Path(folder)
            for d in list(dirs):
                f = base / d
                if (
                    ignored(f.relative_to(root).as_posix(), excluded)
                    or f.is_symlink()
                    or getattr(f, "is_junction", lambda: False)()
                ):
                    skipped["excluded_dirs"] += 1
                    dirs.remove(d)
            for name in sorted(names):
                k = (base / name).relative_to(root).as_posix()
                if ignored(k, excluded):
                    skipped["excluded_files"] += 1
                    continue
                if match_path(k, opts["include"]):
                    queue.append((k, "include"))
                    included.update(x for x in opts["include"] if match_path(k, [x]))
                elif opts["scope"] == "project":
                    queue.append((k, "project"))
    for pat in set(opts["include"]) - included:
        warnings.add("no matching allowed file: " + pat)

    def module(parts):
        found = False
        for n in range(1, len(parts) + 1):
            prefix = "/".join(parts[:n])
            for key in (prefix + "/__init__.py", prefix + ".py"):
                if (root / key).is_file():
                    queue.append((key, "import"))
                    found = True
        return found

    def inspect(key, data):
        try:
            tree = ast.parse(data, filename=key)
        except (SyntaxError, UnicodeError, ValueError, RecursionError):
            warnings.add("cannot parse " + key)
            return
        definitions = []

        def visit(node, prefix=""):
            for child in ast.iter_child_nodes(node):
                if isinstance(
                    child, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
                ):
                    name = prefix + child.name
                    definitions.append(
                        dict(
                            name=name,
                            kind="class"
                            if isinstance(child, ast.ClassDef)
                            else "function",
                            first=child.lineno,
                            last=child.end_lineno,
                        )
                    )
                    visit(
                        child,
                        name
                        + ("." if isinstance(child, ast.ClassDef) else ".<locals>."),
                    )
                else:
                    visit(child, prefix)

        visit(tree)
        if definitions:
            symbols[key] = definitions
        sites = sorted(
            {
                n.lineno
                for n in ast.walk(tree)
                if isinstance(n, ast.Call)
                and isinstance(n.func, ast.Name)
                and n.func.id == "print"
            }
        )
        if sites:
            print_sites[key] = sites
        if opts["scope"] == "entry":
            return
        local = list(Path(key).parts[:-1])
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                if isinstance(node, ast.Import):
                    requests = [(a.name.split("."), []) for a in node.names]
                else:
                    head = (node.module or "").split(".") if node.module else []
                    if node.level:
                        head = local[: max(0, len(local) - node.level + 1)] + head
                    requests = [(head, [a.name for a in node.names if a.name != "*"])]
                for parts, tail in requests:
                    found = module(parts)
                    for name in tail:
                        found = module(parts + [name]) or found
                    if not found and parts and not getattr(node, "level", 0):
                        if not module(list(Path(entry).parts[:-1]) + parts):
                            external.add(parts[0])
            if isinstance(node, ast.Call):
                label = getattr(node.func, "attr", getattr(node.func, "id", ""))
                if label in ("import_module", "__import__"):
                    warnings.add("dynamic import in " + key)
                if label not in DATA_CALLS:
                    continue
                args = node.args[:1] + [
                    kw.value
                    for kw in node.keywords
                    if kw.arg in ("path", "file", "filepath_or_buffer", "fname")
                ]
                if not args:
                    continue
                for arg in args:
                    literals = (
                        arg.elts if isinstance(arg, (ast.List, ast.Tuple)) else [arg]
                    )
                    for x in literals:
                        if not isinstance(x, ast.Constant) or not isinstance(
                            x.value, str
                        ):
                            warnings.add("dynamic path in " + key)
                            continue
                        raw = x.value
                        if not raw or "\0" in raw or len(raw) > 1024:
                            continue
                        f = Path(raw)
                        if f.is_absolute() or ".." in f.parts or ":" in raw:
                            warnings.add("external path in " + key)
                            continue
                        if (root / f).is_file():
                            queue.append((f.as_posix(), "literal"))

    i = 0
    while i < len(queue):
        key, reason = queue[i]
        i += 1
        if key in visited:
            continue
        visited.add(key)
        f = root / key
        if relative(root, f, excluded) != key or not f.is_file():
            ensure(key != entry, "missing, excluded or linked entry")
            skipped["excluded_or_linked"] += 1
            continue
        if f.stat().st_size > limit:
            ensure(key != entry, "entry exceeds per-file limit")
            skipped["oversized"] += 1
            warnings.add("file omitted by size limit")
            continue
        safe(key)
        data = sample(f)
        total += len(data)
        records[key] = dict(
            reason=reason, kind=category(key), size=len(data), sha256=sha(data)
        )
        if capture:
            ensure(
                total <= MAX // 2,
                "selected snapshot exceeds 24 MiB; narrow scope or exclusions",
            )
            stored[key] = p.add("file", data, name=key).id
        if key.endswith(".py"):
            inspect(key, data)
    if total > MAX // 2:
        warnings.add("snapshot exceeds 24 MiB; narrow scope for a single .trace")
    report = dict(
        options=opts,
        files=records,
        bytes=total,
        skipped=dict(skipped),
        external_imports=sorted(external),
        symbols=symbols,
        print_sites=print_sites,
        warnings=sorted(warnings),
    )
    if not capture:
        return report
    ensure(
        total <= MAX // 2,
        "selected snapshot exceeds 24 MiB; narrow scope or exclusions",
    )
    snap = p.add(
        "snapshot",
        canon(stored),
        sorted(stored.values()),
        note="main",
        exclude=excluded,
    )
    p.event("snapshot", snap.id)
    return report, snap


def scan(p, entry="main.py", **settings):
    opt = options(entry, **settings)
    result = scan_files(p, opt)
    save(p.home / "plan.json", opt, replace=True)
    return result


@dataclass(frozen=True)
class MainResult:
    run: object
    bundle: object
    submission: object
    report: dict


def launch(p, args=(), *, entry=None, stdin=(), out=None, submit=False, settings=None):
    from .recording import Process, Python, Files
    from .runner import execute
    from .linux import Linux
    from .printproof import command, cli_path

    plan = p.home / "plan.json"
    if settings is not None:
        opts = options(entry or "main.py", **settings)
    elif plan.is_file():
        opts = options(**read(plan))
        ensure(not entry or opts["entry"] == entry, "entry differs from saved plan")
    else:
        opts = options(entry or "main.py")
    ensure(not isinstance(args, str), "pass an argv list")
    ensure(not submit or p.session, "submission needs a connected witness")
    level = opts["level"]
    proof = level == "proof"
    if proof:
        ensure(not args and p.session, "proof requires witness, no argv")
    else:
        ensure(not stdin, "--stdin is for proof mode only; normal mode inherits stdin")
    if out:
        target = Path(out)
        ensure(
            target.suffix == ".trace" and not target.exists(),
            "use a new .trace output path",
        )
    report, snap = scan_files(p, opts, capture=True)
    if report["warnings"]:
        print("TracePaper scan", " | ".join(report["warnings"][:8]), file=sys.stderr)
    if settings is not None or not plan.exists():
        save(plan, opts, replace=True)
    opts = report["options"]
    entry = opts["entry"]
    chain = [Process()]
    if level != "summary":
        chain.insert(0, Files())
    if level in ("process", "function", "line"):
        chain.insert(1, Python())
    if opts["linux"]:
        chain.append(Linux())
    spec = None
    if proof:
        spec = (
            list(stdin),
            cli_path(None),
            lambda pin: print("TracePaper start", pin, file=sys.stderr, flush=True),
        )
    cmd = command(entry) if proof else ["python", entry, *args]
    run = execute(
        p,
        cmd,
        {},
        [],
        None,
        opts["api"],
        chain,
        opts["platform_temp"],
        proof_options=spec,
        scan=(report, snap),
    )
    target = Path(out) if out else p.home / "exports" / (run.id + ".trace")
    bundle = p.export(target, runs=[run])
    submission = p.session.submit(bundle, project_id=p.id) if submit else None
    return MainResult(run, bundle, submission, report)


def autorun(file, *, root=None, session=None, **settings):
    """Place inside the __main__ guard before any experimental side effects."""
    if os.getenv("TRACEPAPER_ACTIVE"):
        return
    from .project import open_project, init

    src = Path(file).resolve()
    directory = Path(root).resolve() if root else src.parent
    ensure(
        Path.cwd().resolve() == directory,
        "launch from project root or pass root=Path.cwd()",
    )
    entry = src.relative_to(directory).as_posix()
    p = (
        open_project(directory)
        if (directory / ".tracepaper").is_dir()
        else init(directory, name=directory.name)
    )
    if session is not None:
        session.connect(p)
    elif (
        p.cfg.get("server")
        and os.getenv("TRACEPAPER_SERVER") == p.cfg["server"]
        and (os.getenv("TRACEPAPER_TOKEN_FILE") or os.getenv("TRACEPAPER_TOKEN"))
    ):
        from .remote import login

        secret = (
            Path(os.environ["TRACEPAPER_TOKEN_FILE"]).read_text().strip()
            if os.getenv("TRACEPAPER_TOKEN_FILE")
            else os.environ["TRACEPAPER_TOKEN"]
        )
        login(p.cfg["server"], trust=p.cfg["trust"], token=secret).connect(p)
    result = launch(p, sys.argv[1:], entry=entry, settings=settings or None)
    print("TracePaper", result.bundle.path, file=sys.stderr)
    if result.run.gaps:
        print("Capture gaps", result.run.gaps, file=sys.stderr)
    raise SystemExit(result.run.exit_code if result.run.exit_code is not None else 1)
