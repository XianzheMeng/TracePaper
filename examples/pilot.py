"""A synthetic evaluation. Registers only with the server explicitly provided by the operator."""

import argparse
import json
from pathlib import Path

import tracepaper as tp

EVALUATE = """import csv, json
from pathlib import Path
from tracepaper import capture_call
def fixture(item):
    return {'prediction': 'B' if item=='042' else 'A' if item=='077' else ('B' if int(item)%2 else 'A')}
rows=list(csv.DictReader(open('test.csv',encoding='utf8')))
pred=[capture_call(fixture,endpoint='https://fixture.invalid/test',model='synthetic',request={'item':r['id']})['prediction'] for r in rows]
hits=sum(r['label']==v for r,v in zip(rows,pred))
Path('predictions.csv').write_bytes(('id,prediction\\n'+''.join(r['id']+','+v+'\\n' for r,v in zip(rows,pred))).encode())
Path('result.json').write_text(json.dumps(dict(score=hits)),encoding='utf8')
print('correct',hits)
"""


def csv_bytes(edit=False):
    return (
        "id,label\n"
        + "".join(
            f"{n:03}," + ("B" if n % 2 or (n == 42 and edit) else "A") + "\n"
            for n in range(1, 101)
        )
    ).encode()


def pilot(folder, session):
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=False)
    root = folder / "author"
    p = tp.init(root, name="Label audit", trust=session.trust)
    pid = session.connect(p)
    (root / "evaluate.py").write_text(EVALUATE, encoding="utf8")
    test = root / "test.csv"
    test.write_bytes(csv_bytes())
    v1 = p.dataset("test.csv", name="D1", key="id", reference="official-v1")
    p.start(api="metadata")
    previous = None
    summaries = []
    try:
        for edit in [False, True]:
            if edit:
                test.write_bytes(csv_bytes(True))
                v = p.dataset("test.csv", name="D2", key="id", parents=[v1])
                assert list(p.diff(v1, v, key="id")["changed"]) == ["042"]
            else:
                v = v1
            run = p.run(
                ["python", "evaluate.py"],
                inputs={"test.csv": v},
                outputs=["predictions.csv", "result.json"],
                seed=42,
            )
            if run.state != "succeeded":
                rec = p.docs("run")[run.id]
                raise RuntimeError(
                    (run, p.raw(p.docs("art")[rec["logs"]["stderr"]]["blob"]))
                )
            assert len(p.calls(run)) == 100
            claim = p.bind(
                location="Table 2 / Accuracy",
                statement="Correct on official D1 out of 100",
                runs=[run],
                field="result.json#/score",
                rule="exact-match@1",
                value="99" if edit else "98",
                reference="official-v1",
            )
            p.sync(retry=False)
            out = folder / ("D2.trace" if edit else "D1.trace")
            bundle = p.export(out, claims=[claim])
            sub = session.submit(bundle, project_id=pid, previous=previous)
            previous = sub.id
            review = tp.review(out, trust=session.trust)
            review.verify(
                trust=session.trust,
                scopes=["lineage", "integrity", "time", "execution"],
            )
            from dataclasses import asdict

            reference = folder / "reviewer.csv"
            reference.write_bytes(csv_bytes())
            review.recalculate(
                claim.id,
                policy=dict(
                    rule="exact-match@1", reference="official-v1", csv=reference
                ),
            )
            receipt = dict(submission=sub.id, report=asdict(review.report()))
            summaries.append(receipt)
            print(sub.id, receipt["report"]["findings"][-1])
    finally:
        p.stop()
    (folder / "checks.json").write_text(
        json.dumps(summaries, indent=2), encoding="utf8"
    )
    return summaries


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("folder", type=Path)
    cli.add_argument("--server", default="http://127.0.0.1:8765")
    cli.add_argument("--trust", required=True)
    cli.add_argument("--token-file", required=True)
    a = cli.parse_args()
    pilot(
        a.folder,
        tp.login(a.server, trust=a.trust, token=Path(a.token_file).read_text().strip()),
    )
