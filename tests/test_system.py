import threading
from datetime import datetime, timedelta, timezone

import pytest
import requests
from nacl.exceptions import BadSignatureError
from werkzeug.serving import make_server

import tracepaper as tp
from examples.pilot import csv_bytes, pilot
from tracepaper.core import b64, canon, read, seal, sign, verify_batch, write
from tracepaper.server import create_app, initialize, new_account


@pytest.fixture()
def service(tmp_path):
    state = tmp_path / "registry"
    trust = initialize(state)
    write(tmp_path / "ref.csv", csv_bytes())
    http = make_server("127.0.0.1", 0, create_app(state), threaded=True)
    t = threading.Thread(target=http.serve_forever, daemon=True)
    t.start()
    url = "http://127.0.0.1:" + str(http.server_port)
    s = tp.login(url, trust=trust, token=(state / "owner.token").read_text().strip())
    yield tmp_path, s, state
    http.shutdown()
    http.server_close()


def test_full(service):
    root, s, state = service
    demo = root / "pilot"
    results = pilot(demo, s)
    for i, expected in enumerate(["VERIFIED", "CONTRADICTED"]):
        report = {f["scope"]: f["verdict"] for f in results[i]["report"]["findings"]}
        assert report == dict(
            integrity="VERIFIED",
            lineage="VERIFIED",
            source=expected,
            score=expected,
            reported="VERIFIED",
            execution="UNVERIFIED",
            time="UNVERIFIED",
        )
    p = tp.open_project(demo / "author")
    runs = p.history()
    assert len(runs) == 2
    assert len(p.calls(runs[0])) == 100
    assert len(p.lineage(runs[0].output("result.json"))) > 1
    p.restore(runs[1], into=root / "restore")
    assert read(root / "restore" / "result.json")["score"] == 98
    review = tp.review(demo / "D2.trace", trust=s.trust)
    cid = review.m["claims"][0]["id"]
    assert (
        review.recalculate(
            cid, policy={"rule": "exact-match@1", "reference": "official-v1"}
        ).verdict
        == "UNVERIFIED"
    )
    assert (
        review.recalculate(
            cid,
            policy={
                "rule": "exact-match@1",
                "reference": "official-v1",
                "csv": root / "ref.csv",
            },
        ).verdict
        == "CONTRADICTED"
    )
    with pytest.raises(ValueError):
        review.replay(runs[0].id, sandbox="unsafe")
    sid = results[0]["submission"]
    assert s.index(results[1]["submission"])["previous"] == sid
    token = s.grant(
        sid, expires_at=(datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    )
    limited = tp.login(s.server, token=token, trust=s.trust)
    assert limited.index(sid)["revision"] == 1
    with pytest.raises(ValueError):
        limited.index(results[1]["submission"])
    with pytest.raises(ValueError):
        limited.archive(sid, demo / "D1.trace", upload=True)
    s.archive(sid, demo / "D1.trace", upload=True)
    downloaded = limited.download(sid, into=root / "copy.trace")
    assert downloaded.read_bytes() == (demo / "D1.trace").read_bytes()
    with pytest.raises(ValueError, match="409"):
        s._archive(sid, b"overwrite")
    with pytest.raises(ValueError, match="404"):
        s.request("POST", f"submissions/{sid}/checks", {})
    s.revoke(token)
    with pytest.raises(ValueError):
        limited.index(sid)
    with pytest.raises(ValueError):
        tp.login(s.server, token=new_account(state), trust=s.trust).index(sid)
    other = initialize(root / "other")
    with pytest.raises(BadSignatureError):
        tp.review(demo / "D1.trace", trust=other)
    for change in ["claim", "receipt", "blob", "delete", "swap", "receipt_removed"]:
        doc = read(demo / "D2.trace")
        m = doc["manifest"]
        if change == "claim":
            m["claims"][0]["value"] = "100"
        if change == "receipt":
            m["receipts"][0]["record"]["body"]["received"] = "yesterday"
        if change == "blob":
            doc["blobs"][next(iter(doc["blobs"]))] = "YQ=="
        if change == "delete":
            doc["blobs"].popitem()
        if change == "swap":
            doc["index"] = read(demo / "D1.trace")["index"]
        if change == "receipt_removed":
            m["receipts"].pop()
        with pytest.raises((ValueError, BadSignatureError)):
            tp.review(doc, trust=s.trust)


def test_temp_and_retry(service):
    root, s, state = service
    p = tp.init(root / "proj", name="demo", trust=s.trust)
    (p.root / "a.py").write_text("print(42)")
    p.snapshot()
    with p.db() as d:
        packet = d.execute("SELECT packet FROM events").fetchone()[0]
        assert b"project" not in packet
    p.attach(s)
    s.register(p)
    route = f"streams/{p.stream}/batches"
    first = s.request("POST", route, dict(sealed=b64(packet)))
    assert p.status().pending == 1
    assert p.sync().pending == 0
    assert first == s.receipt(p.stream, 1)
    with pytest.raises(ValueError):
        s.request(
            "POST", route, dict(sealed=b64(packet[:-1] + bytes([packet[-1] ^ 1])))
        )
    h = verify_batch(first, s.trust)
    h["digest"] = "a" * 64
    conflict = seal(s.trust["box"], canon(sign(p.sk, "device", h)))
    with pytest.raises(ValueError, match="409"):
        s.request("POST", route, dict(sealed=b64(conflict)))
    assert s.receipt(p.stream, 1)["signature"] == first["signature"]


def test_offline(service):
    root, s, state = service
    p = tp.init(root / "project", name="offline")
    (p.root / ".env").write_text("not uploaded")
    (p.root / "app.py").write_text("print(1)")
    p.snapshot()
    assert p.status().pending == 1
    wrong = tp.login("http://127.0.0.1:1", token="fake", trust=s.trust)
    wrong.connect(p)
    assert p.status().pending == 1
    s.connect(p)
    assert p.status().pending == 0
    run = p.run(["python", "app.py"], inputs={}, outputs=["missing.json"])
    assert run.gaps
    c = p.bind(
        location="T",
        statement="test",
        runs=[run],
        field="missing.json#/value",
        rule="mean-json@1",
        value="0",
    )
    p.sync()
    b = p.export(root / "draft.trace", claims=[c])
    r = tp.review(b.path, trust=s.trust)
    assert all(
        f.verdict == "UNVERIFIED"
        for f in r.verify(
            trust=s.trust, scopes=["score", "lineage", "integrity"]
        ).findings
    )
    assert ".env" not in p.raw(p.docs("art")[run.snapshot]["blob"]).decode()
    assert requests.get(s.server + "/v1/overview").status_code == 401
    assert requests.get(s.server + "/v1/projects").status_code == 401
