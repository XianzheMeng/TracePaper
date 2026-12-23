"""Print-v1: deterministic Python subset -> public input of a fixed Triton VM program.
Only the author's machine runs Python. The verifier compiles the source as data.
"""

import ast
import io
import os
import struct
import sys
import subprocess
import tempfile
import tokenize
from pathlib import Path

from .core import canon, digest, ensure, parse, read, safe, sha, verify_batch

VM = "dec934d391554dd16bc762479cb0a97cb4048ec999d425496916a080f99be2209b3138689e96c361"
PROFILE = "tracepaper.print-u32/1"
RESERVED = {"print", "int", "input", "sum", "__debug__"}
OPS = {ast.Add: 2, ast.Sub: 3, ast.Mult: 4}
CLI_WIN_HASH = "1801e9dbec892e6a41974d10d6104877af389d932207b502e993f1a65753191d"


def u32(value):
    ensure(type(value) is int and 0 <= value < 2**32, "only unsigned 32-bit integers")
    return value


def compile_source(source, values):
    ensure(len(source) <= 16384 and b"\0" not in source, "source exceeds profile")
    encoding, _ = tokenize.detect_encoding(io.BytesIO(source).readline)
    ensure(encoding in ("utf-8", "utf-8-sig"), "UTF-8 required")
    ensure(
        isinstance(values, list) and len(values) <= 128, "public input array required"
    )
    stdin = list(map(u32, values))
    tree = ast.parse(source.decode("utf-8-sig"), mode="exec")
    code = []
    slots = {}
    prints = 0

    def put(*args):
        code.extend(args)
        ensure(len(code) <= 512, "print-v1 limit is 512 words")

    def text(s):
        for b in s.encode("utf8"):
            put(8, b)

    def call(e, name):
        return (
            isinstance(e, ast.Call)
            and isinstance(e.func, ast.Name)
            and e.func.id == name
            and not e.keywords
        )

    def expr(e):
        if isinstance(e, ast.Constant):
            put(1, u32(e.value))
        elif isinstance(e, ast.Name) and e.id in slots:
            put(6, slots[e.id])
        elif isinstance(e, ast.BinOp) and type(e.op) in OPS:
            expr(e.left)
            expr(e.right)
            put(OPS[type(e.op)])
        elif (
            call(e, "int")
            and len(e.args) == 1
            and call(e.args[0], "input")
            and not e.args[0].args
        ):
            ensure(stdin, "missing public stdin")
            put(1, stdin.pop(0))
        elif (
            call(e, "sum")
            and len(e.args) == 1
            and isinstance(e.args[0], (ast.List, ast.Tuple))
        ):
            put(1, 0)
            for term in e.args[0].elts:
                expr(term)
                put(2)
        else:
            raise ValueError(f"unsupported expression on line {e.lineno}")

    for stmt in tree.body:
        if isinstance(stmt, (ast.Assign, ast.AugAssign)):
            if isinstance(stmt, ast.Assign):
                ensure(len(stmt.targets) == 1, "single assignment only")
                target = stmt.targets[0]
                expr(stmt.value)
            else:
                target = stmt.target
                ensure(type(stmt.op) in OPS, "unsupported update")
                expr(target)
                expr(stmt.value)
                put(OPS[type(stmt.op)])
            ensure(
                isinstance(target, ast.Name) and target.id not in RESERVED,
                "invalid variable",
            )
            put(5, slots.setdefault(target.id, len(slots) + 1))
        elif isinstance(stmt, ast.Expr) and call(stmt.value, "print"):
            prints += 1
            for i, arg in enumerate(stmt.value.args):
                if i:
                    text(" ")
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    text(arg.value)
                else:
                    expr(arg)
                    put(7)
            text("\n")
        else:
            raise ValueError(f"unsupported statement on line {stmt.lineno}")
    ensure(prints and not stdin, "need print and exact stdin consumption")
    put(0)
    return code


def command(name):
    ensure(
        safe(name).endswith(".py") and not name.startswith("-"),
        "relative .py entry required",
    )
    return ["python", "-I", "-S", "-B", "-X", "utf8", name]


def spec(name, source, values):
    command(name)
    compile_source(source, values)
    return dict(
        profile=PROFILE,
        entry=name,
        source=sha(source),
        stdin=values,
        newline="CRLF" if os.name == "nt" else "LF",
    )


def inputs(settings, src, start):
    ensure(
        set(settings) == {"profile", "source", "entry", "stdin", "newline"}
        and settings["profile"] == PROFILE,
        "profile mismatch",
    )
    ensure(
        settings["newline"] in ("LF", "CRLF") and settings["source"] == sha(src),
        "changed source",
    )
    context = digest(dict(settings=settings, start=start))
    return list(struct.unpack(">8I", bytes.fromhex(context))) + compile_source(
        src, settings["stdin"]
    )


def render(tokens, newline):
    ensure(
        isinstance(tokens, list) and len(tokens) <= 1024 and len(tokens) % 2 == 0,
        "malformed output",
    )
    buf = bytearray()
    for i in range(0, len(tokens), 2):
        tag = u32(tokens[i])
        n = u32(tokens[i + 1])
        if tag == 7:
            buf.extend(str(n).encode("ascii"))
        elif tag == 8 and n < 256:
            buf.append(n)
        else:
            raise ValueError("invalid output token")
    return bytes(buf).replace(b"\n", b"\r\n") if newline == "CRLF" else bytes(buf)


def cli_path(cli):
    path = Path(cli or os.getenv("TRACEPAPER_TRITON", "")).expanduser()
    ensure(
        path.is_absolute() and path.is_file(),
        "provide absolute path to trusted triton-cli 4.0.0",
    )
    if os.name == "nt":
        ensure(
            sha(path.read_bytes()) == CLI_WIN_HASH,
            "use official Windows x64 v4.0.0 executable",
        )
    if sys.platform.startswith("linux"):
        ensure(
            sha(path.read_bytes())
            == "52c540bf011e3b7ab49b0e44ad43899f8dfde9476feb4d10f54361f1112bae5b",
            "use official Linux x64 v4.0.0 executable",
        )
    return path.resolve()


def invoke(cli, cwd, *args):
    exe = cli_path(cli)
    with subprocess.Popen(
        [str(exe), *args],
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env={**os.environ, "RAYON_NUM_THREADS": "2"},
    ) as proc:
        try:
            out, err = proc.communicate(timeout=120)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise ValueError("Triton timeout")
    ensure(
        proc.returncode == 0,
        "Triton failed or rejected proof: " + err[:200].decode(errors="replace"),
    )
    return out


def check_claim(claim, settings, src, start, stdout):
    ensure(
        set(claim) == {"program_digest", "version", "input", "output"}
        and claim["program_digest"] == VM
        and type(claim["version"]) is int
        and claim["version"] == 2,
        "wrong VM or claim format",
    )
    ensure(
        canon(claim["input"]) == canon(inputs(settings, src, start)),
        "proof bound to different code, inputs or start",
    )
    ensure(
        render(claim["output"], settings["newline"]) == stdout,
        "stdout differs from VM output",
    )


def verify_bytes(claim, proof, settings, src, start, stdout, cli):
    check_claim(claim, settings, src, start, stdout)
    ensure(0 < len(proof) <= 12 * 1024 * 1024, "invalid proof length")
    with tempfile.TemporaryDirectory(prefix="tp-verify-") as d:
        work = Path(d)
        ensure(
            invoke(cli, work, "--version").strip() == b"triton-cli 4.0.0",
            "wrong CLI version",
        )
        (work / "triton.claim").write_bytes(canon(claim))
        (work / "triton.proof").write_bytes(proof)
        invoke(cli, work, "verify")


def prove(settings, src, start, stdout, cli):
    with tempfile.TemporaryDirectory(prefix="tp-prove-") as d:
        work = Path(d)
        words = inputs(settings, src, start)
        (work / "in").write_text(",".join(map(str, words)), encoding="ascii")
        invoke(
            cli,
            work,
            "prove",
            "--program",
            str(Path(__file__).resolve().with_name("printvm.tasm")),
            "--input-file",
            "in",
        )
        claim = read(work / "triton.claim")
        proof = (work / "triton.proof").read_bytes()
    verify_bytes(claim, proof, settings, src, start, stdout, cli)
    return canon(claim), proof


def verify_run(review, rid, cli, expected_start, expected_source, expected_stdout):
    r = review.m["runs"][rid]
    ensure(
        review.index
        and rid in review.starts & review.ends
        and r["state"] == "succeeded"
        and r["exit_code"] == 0,
        "need signed successful run and submission",
    )
    ensure("print_spec" in r and "print_proof" in r, "missing execution proof")
    ensure(
        not r["gaps"]
        and review.seal_status(rid) in {"SEALED", "COUNTERSIGNED", "APPENDED"},
        "missing signed evidence",
    )
    settings = r["print_spec"]
    ensure(
        r["command"] == command(settings["entry"])
        and not r["inputs"]
        and not r["expected"],
        "wrong invocation",
    )
    receipt = next(
        rc
        for rc in review.m["receipts"]
        if (h := verify_batch(rc, review.trust))["kind"] == "start" and h["run"] == rid
    )
    start = digest(receipt)
    ensure(start == expected_start, "different authorized run")
    files = parse(review.raw(r["snapshot"]))
    src = review.raw(files[settings["entry"]])
    stdout = review.raw(r["logs"]["stdout"])
    log = review.items[r["logs"]["stdout"]]
    ensure(
        log["kind"] == "log" and log["name"] == "stdout" and log["run"] == rid,
        "wrong output log",
    )
    pos = 0
    for event in review.timeline(rid):
        if event["op"] == "log.chunk" and event.get("stream") == "stdout":
            chunk = review.raw(event["version"])
            ensure(
                event["offset"] == pos and stdout[pos : pos + len(chunk)] == chunk,
                "inconsistent stdout timeline",
            )
            pos += len(chunk)
        if event.get("path") == settings["entry"] and "version" in event:
            ensure(review.raw(event["version"]) == src, "inconsistent source timeline")
    ensure(pos == len(stdout), "incomplete stdout timeline")
    if expected_source is not None:
        ensure(src == expected_source, "source differs from independent copy")
    if expected_stdout is not None:
        ensure(stdout == expected_stdout, "stdout differs from independent copy")
    ids = r["print_proof"]
    ensure(set(ids) == {"claim", "proof"}, "missing proof objects")
    for k, i in ids.items():
        a = review.items[i]
        ensure(a["kind"] == "triton." + k and a["run"] == rid, "wrong proof artifact")
    claim = parse(review.raw(ids["claim"]))
    proof = review.raw(ids["proof"])
    verify_bytes(claim, proof, settings, src, start, stdout, cli)
    return dict(
        status="PRINT_VERIFIED",
        profile=PROFILE,
        run=rid,
        entry=settings["entry"],
        start=start,
        source_sha256=sha(src),
        stdin=settings["stdin"],
        stdout=stdout.decode("utf8"),
        stdout_sha256=sha(stdout),
        proof_bytes=len(proof),
    )
