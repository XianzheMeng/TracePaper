import os
from pathlib import Path
import pytest
import tracepaper as tp
from tracepaper.core import parse, read, canon, b64
from tracepaper.printproof import compile_source, verify_bytes, spec, prove
from examples.proof_demo import SRC, experiment
from test_system import service


def test_profile_rejects():
    for s in (
        b"import os\nprint(1)",
        b"print(open('data'))",
        b"print(1.0)",
        b"print=lambda:99\nprint()",
        b"print(True)",
        b"print(4294967296)",
        b"print(int(input()))",
        b"print('x',end='')",
        b"print(-1)",
        b"print(unknown)",
        b"print(__import__('sys'))",
        b"print(1)\nexit()",
    ):
        with pytest.raises(ValueError):
            compile_source(s, [])


requires_vm = pytest.mark.skipif(
    not os.getenv("TRACEPAPER_TRITON"), reason="needs Triton CLI"
)


@requires_vm
def test_public_print(service):
    root, s, state = service
    result = experiment(root, s)
    rev = tp.review(root / "score.trace", trust=s.trust)
    rid = result["run"]
    record = rev.inspect(rid)
    pin = result["start"]
    out = (root / "stdout.txt").read_bytes()
    assert result["status"] == "PRINT_VERIFIED"
    assert rev.verify_print(rid, expected_start=pin, expected_stdout=out)["stdin"] == [
        96
    ]
    for args in [
        dict(expected_stdout=out.replace(b"98", b"99")),
        dict(expected_source=SRC + b"# same output\n"),
    ]:
        with pytest.raises(ValueError):
            rev.verify_print(rid, expected_start=pin, **args)
    with pytest.raises(ValueError):
        rev.verify_print(rid, expected_start="0" * 64)
    ids = record["print_proof"]
    c = parse(rev.raw(ids["claim"]))
    proof = rev.raw(ids["proof"])
    settings = record["print_spec"]
    # A consistent claim with changed output must still fail cryptographic verification.
    edit = parse(canon(c))
    edit["output"][-3] = 99
    with pytest.raises(ValueError, match="Triton failed"):
        verify_bytes(edit, proof, settings, SRC, pin, out.replace(b"98", b"99"), None)
    for change in (
        "different_source",
        "different_input",
        "different_start",
        "altered_bytes",
        "no_newline",
        "wrong_vm",
    ):
        claim = parse(canon(c))
        src = SRC + b"# same answer" if change == "different_source" else SRC
        st = spec("score.py", src, [97] if change == "different_input" else [96])
        if change == "wrong_vm":
            claim["program_digest"] = "0" * 80
        with pytest.raises(ValueError):
            verify_bytes(
                claim,
                proof[:-8] if change == "altered_bytes" else proof,
                st,
                src,
                "a" * 64 if change == "different_start" else pin,
                out.rstrip() if change == "no_newline" else out,
                None,
            )
    for i in [ids["proof"], record["logs"]["stdout"], rev.files_at(rid, 0)["score.py"]]:
        bundle = read(root / "score.trace")
        bundle["blobs"][rev.items[i]["blob"]] = b64(b"replaced")
        with pytest.raises(ValueError):
            tp.review(bundle, trust=s.trust)


@requires_vm
def test_print_vm_arithmetic():
    src = 'x = sum([1, 2, 3])\nx *= 7\nx -= 1\nx += 1\nprint("分数",x,0)\nprint(4294967295)\n'.encode()
    out = ("分数 42 0" + os.linesep + "4294967295" + os.linesep).encode()
    prove(spec("score.py", src, []), src, "test", out, None)
    for bad in (b"print(0-1)", b"print(4294967295+1)", b"print(65536*65536)"):
        with pytest.raises(ValueError):
            prove(spec("score.py", bad, []), bad, "test", b"0\n", None)
