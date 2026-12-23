"""Standalone offline evidence browser. Never evaluates captured HTML or scripts."""

from pathlib import Path
from .core import canon, write


def render(r, path):
    records = {}
    for rid, rec in r.m["runs"].items():
        events = list(r.timeline(rid))
        for e in events:
            e["ns"] = str(e["ns"])
        records[rid] = dict(
            record=rec,
            verified=r.print_results.get(rid),
            events=events,
            checks=r.checkpoints(rid),
            seal=r.seal_status(rid),
            initial=r.files_at(rid, 0)
            if r.items[rec["snapshot"]]["blob"] in r.blobs
            else {},
        )
    payload = (
        canon(
            dict(
                runs=records,
                index=r.index,
                root=r.root,
                items=r.items,
                blobs=r.blobs,
                missing=r.m["missing"],
                gaps=r.m.get("capture_gaps", []),
            )
        )
        .decode()
        .replace("<", "\\u003c")
    )
    html = (
        Path(__file__)
        .with_name("viewer.html")
        .read_text("utf8")
        .replace("/*DATA*/", payload)
    )
    return write(path, html.encode("utf8"))
