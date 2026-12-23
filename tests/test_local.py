import time

import pytest

from tracepaper import init, review
from tracepaper.core import read


def test_keys_and_redaction(tmp_path):
    p = init(tmp_path / "r", name="data")
    root = p.root
    (root / ".env").write_text("SECRET")
    (root / "secrets.txt").write_text("private token")
    (root / ".traceignore").write_text("secrets.txt")
    p.start(interval_s=1)
    try:
        (root / "code.py").write_text("print('one')")
        for _ in range(30):
            if len([a for a in p.docs("art").values() if a["kind"] == "snapshot"]) >= 2:
                break
            time.sleep(0.15)
        assert any(a.get("name") == "code.py" for a in p.docs("art").values())
        assert not any(
            a.get("name") in {".env", "secrets.txt"} for a in p.docs("art").values()
        )
        (root / "code.py").write_text("""from tracepaper import capture_call
from pathlib import Path
import os
capture_call(lambda **kw:kw,endpoint='https://fixture.invalid',model='fixture',request={'token':'fake','id':'42'})
Path('r.json').write_text('{"value":'+os.environ['TRACEPAPER_SEED']+'}')
""")
        runs = [
            p.run(
                ["python", "code.py"],
                seed=i,
                inputs={},
                outputs=["r.json"],
                api="redacted",
            )
            for i in (1, 3)
        ]
        assert not p.diff(runs[0].id, runs[1].id)["changed"]
        c = p.bind(
            runs=runs,
            field="r.json#/value",
            statement="mean",
            location="t",
            rule="mean-json@1",
            value=2,
        )
        r = review(p.export(tmp_path / "f.trace", claims=[c]).path, trust=None)
        assert r.recalculate(c.id, policy={"rule": "mean-json@1"}).verdict == "VERIFIED"
        assert b"fake" not in r.raw(p.calls(runs[0])[0].id)
        assert b"[removed]" in r.raw(p.calls(runs[0])[0].id)
        assert (
            r.verify(trust=None, scopes=["integrity"]).findings[-1].verdict
            == "UNVERIFIED"
        )
        with pytest.raises(ValueError):
            p.run(["python", "code.py"], inputs={}, outputs=["../out.json"])
    finally:
        p.stop()


def test_missing_versions(tmp_path):
    p = init(tmp_path / "r", name="blank")
    test = p.root / "test.csv"
    test.write_text("id,label\n001,A\n001,B\n")
    with pytest.raises(ValueError):
        p.dataset("test.csv", name="x", key="id")
    test.write_text("id,label\n001,A\n")
    d = p.dataset("test.csv", name="x", key="id")
    (p.root / "job.py").write_text("""from pathlib import Path
Path("result.json").write_text('{"value":100}')
Path("predictions.csv").write_text("id,prediction\\n001,A\\n")
""")
    run = p.run(
        ["python", "job.py"],
        inputs={"test.csv": d},
        outputs=["predictions.csv", "result.json"],
    )
    c = p.bind(
        runs=[run],
        location="row",
        statement="test",
        field="result.json#/value",
        rule="exact-match@1",
        value=100,
    )
    b = p.export(tmp_path / "partial.trace", claims=[c], include_data=False)
    assert d.digest not in read(b.path)["blobs"]
    r = review(b.path, trust=None)
    assert r.recalculate(c.id, policy={"rule": "exact-match@1"}).verdict == "UNVERIFIED"
    with pytest.raises(FileExistsError):
        p.export(b.path, claims=[c])
