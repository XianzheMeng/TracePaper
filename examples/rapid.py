"""No external model, data or service needed for the recording."""

from pathlib import Path
import tracepaper as tp

ORIGINAL = b"score = 98\nprint(score)\n"
CHANGED = b"score = 98\nscore += 1\nprint(score)\n"
JOB = (
    """from pathlib import Path
import os,sys,subprocess,time
code=Path('metric.py')
original=code.read_bytes()
code.chmod(0o600)
start=time.monotonic_ns()
try:
    code.write_bytes(%r)
    child=subprocess.check_output([sys.executable,'metric.py'])
finally:
    code.write_bytes(original)
elapsed=time.monotonic_ns()-start
Path('result.txt').write_bytes(child)
print('score',child.decode().strip(),'elapsed_ns',elapsed)
"""
    % CHANGED
)


def rapid(folder, session=None, collectors=None):
    folder = Path(folder)
    p = tp.init(
        folder / "lab", name="fast edit", trust=session.trust if session else None
    )
    if session:
        session.connect(p)
    (p.root / "metric.py").write_bytes(ORIGINAL)
    (p.root / "job.py").write_text(JOB, encoding="utf8")
    run = p.run(
        ["python", "job.py"],
        outputs=["result.txt"],
        collectors=collectors,
        platform_temp=session is not None,
    )
    b = p.export(folder / "rapid.trace", runs=[run])
    if session:
        sub = session.submit(b, project_id=p.id)
        print("Submission", sub.id)
    r = tp.review(b.path, trust=p.cfg["trust"])
    row = r.inspect(run.id)
    print("Run", run.id, run.state, "gaps", run.gaps)
    print(r.raw(row["logs"]["stdout"]).decode())
    if run.exit_code:
        print(r.raw(row["logs"]["stderr"]).decode(errors="replace"))
    return r, run


if __name__ == "__main__":
    import argparse

    cli = argparse.ArgumentParser()
    cli.add_argument("folder", type=Path)
    cli.add_argument("--linux", action="store_true")
    a = cli.parse_args()
    r, run = rapid(
        a.folder,
        collectors=[tp.Files(), tp.Python(), tp.Process(), tp.Linux()]
        if a.linux
        else None,
    )
    for e in r.timeline(run):
        print(
            e["ordinal"],
            e["source"],
            e["op"],
            e.get("pid", ""),
            e.get("path", ""),
            e.get("version", "")[:8],
        )
    if run.exit_code:
        raise SystemExit(1)
