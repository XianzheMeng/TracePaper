"""Switch the SDK into offline mode after the first signed authorization."""

from pathlib import Path
import tracepaper as tp


class Disconnect(tp.Collector):
    name = "disconnect"

    def start(self, ctx):
        assert ctx.challenge
        ctx.project.session = None


def offline(folder, session):
    folder = Path(folder)
    p = tp.init(folder / "lab", name="offline append", trust=session.trust)
    session.connect(p)
    p.setcfg(interval=1)
    (p.root / "job.py").write_text(
        """from pathlib import Path
import time
for score in (97,98,99):
    Path("progress.txt").write_text(str(score))
    print(score)
    time.sleep(1.1)
""",
        encoding="utf8",
    )
    run = p.run(
        ["python", "job.py"],
        outputs=["progress.txt"],
        platform_temp=True,
        collectors=[tp.Files(), tp.Python(), tp.Process(), Disconnect()],
    )
    n = p.drafts(run)
    assert n >= 3 and not list(p.temp_files(run))
    with p.db() as db:
        assert all(
            b"progress.txt" not in row[0]
            for row in db.execute("SELECT payload FROM drafts")
        )
    session.connect(p)
    p.sync(retry=False)
    assert not p.drafts(run)
    b = p.export(folder / "offline.trace", runs=[run])
    session.submit(b, project_id=p.id)
    r = tp.review(b.path, trust=session.trust)
    checks = r.checkpoints(run)
    assert r.seal_status(run) == "APPENDED"
    assert n == len(checks) == len(list(p.temp_files(run)))
    assert len({c["temp_id"] for c in checks}) == 1
    assert checks[0]["commitment"] == "SEALED"
    assert all(c["commitment"] == "APPENDED" for c in checks[1:])
    for (path, rc), check in zip(p.temp_files(run), checks):
        assert session.open_temp(path, rc)["block"] == check["block"]
    print(n, "frames of the same authorized TEMP sealed after reconnect")
    return r, run
