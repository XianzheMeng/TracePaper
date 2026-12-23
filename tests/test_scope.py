import os
import subprocess
import sys
from pathlib import Path

import pytest
import tracepaper as tp
from tracepaper.core import read
from test_system import service


def project(tmp):
    p = tp.init(tmp / "project", name="main")
    root = p.root
    (root / "pkg").mkdir()
    (root / "pkg/__init__.py").write_text("from .maths import total\n")
    (root / "pkg/maths.py").write_text("def total(x):\n    return int(x)+1\n")
    (root / "main.py").write_text("""from pathlib import Path
from pkg import total
import sys
v=Path('x.txt').read_text()
secret=Path('.env').read_text()
other=Path('ignore.txt').read_text()
read=Path(sys.argv[1]).read_text()
print("result",total(v))
Path('result.txt').write_text(str(total(v)))
""")
    for name in [
        "x.txt",
        "another.txt",
        "other.txt",
        "ignore.txt",
        ".env",
        "explicit.txt",
        "dynamic.txt",
    ]:
        (root / name).write_text("88" if name == "x.txt" else "not needed")
    (root / ".traceignore").write_text("ignore.txt\n")
    return p


def test_scan_scopes(tmp_path):
    p = project(tmp_path)
    small = p.scan(scope="entry", include=["explicit.txt"])
    assert set(small["files"]) == {"main.py", "explicit.txt"}
    auto = p.scan()
    assert set(auto["files"]) == {"main.py", "x.txt", "pkg/__init__.py", "pkg/maths.py"}
    assert "dynamic path in main.py" in auto["warnings"]
    big = p.scan(scope="project", exclude="another.txt")
    assert "other.txt" in big["files"]
    assert not {"another.txt", ".env", "ignore.txt"} & big["files"].keys()
    assert not (p.root / "result.txt").exists()
    with pytest.raises(ValueError):
        p.scan(exclude=["main.py"])
    with pytest.raises(ValueError):
        p.scan(entry="../main.py")
    assert read(p.home / "plan.json")["scope"] == "project"


@pytest.mark.parametrize("level", ["summary", "files", "process", "function", "line"])
def test_modes(tmp_path, level):
    p = project(tmp_path)
    p.scan(level=level, focus=["pkg/math*.py"] if level in ("function", "line") else [])
    result = tp.open_project(p.root).main(["dynamic.txt"])
    assert result.run.exit_code == 0
    r = tp.review(result.bundle.path, trust=None)
    events = list(r.timeline(result.run))
    assert r.raw(r.inspect(result.run.id)["logs"]["stdout"]).strip() == b"result 89"
    assert (p.root / "result.txt").read_text() == "89"
    assert not any(e.get("path") in (".env", "ignore.txt", "other.txt") for e in events)
    assert any(e["op"] == "py.line" for e in events) == (level == "line")
    assert any(e["op"] == "py.call" for e in events) == (level in ("function", "line"))
    assert all(e["path"] == "pkg/maths.py" for e in events if e["op"].startswith("py."))
    if level in ("process", "function", "line"):
        assert any(e.get("path") == "dynamic.txt" and e.get("version") for e in events)
        assert (
            "".join(e["text"] for e in events if e["op"] == "console.write")
            == "result 89\n"
        )
        assert any(e["op"] == "final" and e["path"] == "result.txt" for e in events)
    if level == "summary":
        assert {e["source"] for e in events} <= {"runner", "process"}


def test_changed_file_and_signature(service):
    root, s, _ = service
    p = project(root)
    s.connect(p)
    p.scan(level="process", scope="entry", platform_temp=True)
    (p.root / "main.py").write_text("import pkg\nprint(9)\n")
    res = p.main(submit=True)
    r = tp.review(res.bundle.path, trust=s.trust)
    assert r.seal_status(res.run) == "SEALED"
    assert r.raw(r.files_at(res.run, 0)["main.py"]) == (p.root / "main.py").read_bytes()
    assert not any(e.get("path", "").startswith("pkg/") for e in r.timeline(res.run))
    doc = read(res.bundle.path)
    doc["manifest"]["runs"][res.run.id]["scope"]["options"]["level"] = "line"
    with pytest.raises(ValueError):
        tp.review(doc, trust=s.trust)


def test_direct_launch(tmp_path):
    p = tp.init(tmp_path / "d", name="direct")
    (p.root / "main.py").write_text("""if __name__=='__main__':
    import tracepaper as tp
    tp.autorun(__file__)
    import sys
    print(sys.argv[1])
    raise SystemExit(7)
""")
    p.scan(level="process")
    env = dict(os.environ, PYTHONPATH=str(Path(tp.__file__).parent.parent))
    for args in (["main.py", "hello"], ["-m", "tracepaper", "main", "--", "hello"]):
        r = subprocess.run(
            [sys.executable, *args],
            env=env,
            cwd=p.root,
            timeout=30,
            capture_output=True,
        )
        assert r.returncode == 7, r.stderr
        assert r.stdout.strip() == b"hello"
    assert len(p.history()) == 2
    assert len(list((p.home / "exports").glob("*.trace"))) == 2


@pytest.mark.skipif(not os.getenv("TRACEPAPER_TRITON"), reason="requires Triton")
def test_proof_scope(service):
    root, s, _ = service
    p = project(root)
    s.connect(p)
    (p.root / "main.py").write_text("print(int(input())+1)\n")
    p.scan(scope="entry", level="proof")
    res = p.main(stdin=[96], submit=True)
    r = tp.review(res.bundle.path, trust=s.trust)
    assert (
        r.verify_print(res.run, expected_start=p.start_pin(res.run))["stdout"].strip()
        == "97"
    )
    (p.root / "main.py").write_text("import sys\nprint(96)")
    with pytest.raises(ValueError):
        p.main()


def test_targeted_lines_and_glob(tmp_path):
    p = project(tmp_path)
    report = p.scan(level="line", focus="pkg/*.py", functions="total", lines="2-3")
    assert report["symbols"]["pkg/maths.py"][0]["name"] == "total"
    assert report["print_sites"]["main.py"]
    res = p.main(["dynamic.txt"])
    v = tp.review(res.bundle.path, trust=None)
    wanted = [
        (e["path"], e["function"], e["line"])
        for e in v.timeline(res.run)
        if e["op"].startswith("py.")
    ]
    assert wanted == [("pkg/maths.py", "total", 2)] * 2
    p.scan(level="function", focus="pkg/*.py")
    res = p.main(["dynamic.txt"])
    v = tp.review(res.bundle.path, trust=None)
    assert {e["path"] for e in v.timeline(res.run) if e["op"] == "py.call"} == {
        "pkg/__init__.py",
        "pkg/maths.py",
    }
    with pytest.raises(ValueError):
        p.scan(level="line", lines="99-4")


def test_child_and_omission(tmp_path):
    p = tp.init(tmp_path / "child", name="child")
    (p.root / "child.py").write_text("print('child-output')\n")
    (p.root / "main.py").write_text(
        "import subprocess,sys\nprint('one')\nsubprocess.run([sys.executable,'child.py'],check=True)\n"
    )
    (p.root / "large.dat").write_bytes(b"a" * 1100000)
    report = p.scan(scope="project", limit_mb=1)
    assert "large.dat" not in report["files"] and report["skipped"]["oversized"] == 1
    result = p.main()
    rev = tp.review(result.bundle.path, trust=None)
    events = list(rev.timeline(result.run))
    assert len({e["pid"] for e in events if e["op"] == "console.write"}) == 2
    assert all(e.get("path") != "large.dat" or "version" not in e for e in events)


def test_equal_timestamps_preserve_console_order():
    from tracepaper.recording import event_order

    fragments = [
        dict(ns=10, order=3, pid=21, serial=i, text=t)
        for i, t in enumerate(("result", " ", "89", "\n"))
    ]
    assert (
        "".join(e["text"] for e in sorted(reversed(fragments), key=event_order))
        == "result 89\n"
    )
