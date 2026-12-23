import json
import time
import pytest
import tracepaper as tp
from tracepaper.core import (
    b64,
    canon,
    read,
    verify_batch,
    verify_temp,
    sign,
    seal,
    digest,
    now,
)
from examples.rapid import rapid, ORIGINAL, CHANGED
from test_system import service


def test_rapid(service):
    root, s, state = service
    r, run = rapid(root / "demo", s)
    p = tp.open_project(root / "demo" / "lab")
    assert r.seal_status(run) == "SEALED"
    timeline = list(r.timeline(run))
    row = next(
        x for x in timeline if x["op"] == "exec" and x.get("path") == "metric.py"
    )
    assert r.raw(row["version"]) == CHANGED
    folder = r.restore_at(run, row["ordinal"], into=root / "mid")
    assert (folder / "metric.py").read_bytes() == CHANGED
    final = r.restore_at(run, len(timeline), into=root / "end")
    assert (final / "metric.py").read_bytes() == ORIGINAL
    assert (final / "result.txt").read_text().strip() == "99"
    path, receipt = next(p.temp_files(run))
    raw = path.read_bytes()
    assert b"metric.py" not in raw
    assert s.open_temp(path, receipt)["block"] == r.checkpoints(run)[0]["block"]
    modified = raw[:-1] + bytes([raw[-1] ^ 1])
    with pytest.raises(ValueError, match="mismatch"):
        verify_temp(modified, receipt, s.trust)
    h = verify_batch(receipt, s.trust)
    url = f"streams/{p.stream}/temp/{h['seq']}"
    with pytest.raises(ValueError, match="400"):
        s.request("POST", url, dict(ciphertext=b64(modified)))
    with pytest.raises(ValueError, match="404"):
        s.request("GET", url)
    doc = read(root / "demo" / "rapid.trace")
    doc["manifest"]["receipts"] = [
        x
        for x in doc["manifest"]["receipts"]
        if verify_batch(x, s.trust)["kind"] != "segment"
    ]
    with pytest.raises(ValueError):
        tp.review(doc, trust=s.trust)


def test_one_use(service):
    root, s, state = service
    p = tp.init(root / "p", name="grant")
    s.connect(p)
    rid = "run_one"
    p.event("start", {}, rid)
    p.sync(retry=False)
    old = p.challenge(rid, 0)
    p.event(
        "segment", "first", rid, link=dict(challenge=old, position=0, previous=None)
    )
    p.sync(retry=False)
    assert old != p.challenge(rid, 1)
    prev = s.receipt(p.stream, 2)["record"]["body"]["event"]

    def attempt(n, nonce):
        link = dict(
            position=n, previous=digest("first") if n else None, challenge=nonce
        )
        header = dict(
            stream=p.stream,
            project=p.id,
            run=rid,
            seq=3,
            prev=digest(prev),
            observed_at=now(),
            kind="segment",
            digest=digest("different"),
            link=link,
        )
        packet = seal(s.trust["box"], canon(sign(p.sk, "device", header)))
        return s.request(
            "POST", f"streams/{p.stream}/batches", dict(sealed=b64(packet))
        )

    with pytest.raises(ValueError, match="409"):
        attempt(0, old)
    with pytest.raises(ValueError, match="400"):
        attempt(1, old)
    with pytest.raises(ValueError, match="400"):
        attempt(1, "c" * 64)
    attempt(1, p.challenge(rid, 1))


def test_draft(service):
    root, s, state = service
    p = tp.init(root / "p", name="draft")
    (p.root / "demo.py").write_text("print('draft')")
    run = p.run(["python", "demo.py"], platform_temp=True)
    b = p.export(root / "draft.trace", runs=[run])
    assert tp.review(b.path, trust=None).seal_status(run) == "PENDING"
    s.connect(p)
    b = p.export(root / "late.trace", runs=[run])
    s.submit(b, project_id=p.id)
    assert tp.review(b.path, trust=s.trust).seal_status(run) == "UNANCHORED"
    assert not list(p.temp_files(run))


def test_multiple(service):
    root, s, state = service

    class Example(tp.Collector):
        name = "custom"

        def start(self, c):
            c.emit(self.name, "custom.start", value=42)

    p = tp.init(root / "p", name="multi")
    s.connect(p)
    p.setcfg(interval=1)
    (p.root / "demo.py").write_text("import time;print('hello');time.sleep(1.45)")
    run = p.run(
        ["python", "demo.py"],
        platform_temp=True,
        collectors=[tp.Files(), tp.Python(), Example()],
    )
    b = p.export(root / "multi.trace", runs=[run])
    s.submit(b, project_id=p.id)
    r = tp.review(b.path, trust=s.trust)
    assert r.seal_status(run) == "SEALED"
    files = list(p.temp_files(run))
    assert len(files) >= 2
    assert any(e["op"] == "custom.start" for e in r.timeline(run))
    with pytest.raises(ValueError):
        verify_temp(files[0][0].read_bytes(), files[1][1], s.trust)


def test_offline_append(service):
    from examples.offline import offline

    root, s, state = service
    offline(root / "reconnected", s)
