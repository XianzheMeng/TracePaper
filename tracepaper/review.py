from __future__ import annotations

import csv
import io
from dataclasses import asdict
from decimal import Decimal, InvalidOperation
from fractions import Fraction
from pathlib import Path

from .core import (
    MAX,
    commitment_status,
    Finding,
    Report,
    V,
    artifact,
    b64,
    canon,
    check_hash,
    digest,
    ensure,
    now,
    parse,
    read,
    refid,
    safe,
    sha,
    trust_dict,
    un64,
    verify_batch,
    verify_sig,
)
from .project import ancestors, delta, rows, tree_refs


def number(x):
    ensure(len(str(x)) <= 80, "numeric field too long")
    d = Decimal(str(x))
    ensure(d.is_finite() and abs(d.as_tuple().exponent) <= 50, "unsupported precision")
    return Fraction(d)


def labels(raw, field="label"):
    reader = csv.reader(io.StringIO(raw.decode("utf-8-sig"), newline=""), strict=True)
    cols = next(reader, [])
    ensure(len(set(cols)) == len(cols) and field in cols, "invalid columns")
    d = rows(raw, "id")
    ensure(all(v[field].strip() for v in d.values()), "empty field")
    return {k: v[field] for k, v in d.items()}


def build(p, claims, anonymous, include_data):
    all_claims = p.docs("claim")
    selected = [all_claims[refid(c)] for c in claims]
    ensure(selected, "select claims")
    rids = {rid for c in selected for rid in c["runs"]}
    runs = {i: r for i, r in p.docs("run").items() if i in rids}
    items = ancestors([i for r in runs.values() for i in tree_refs(r)], p.docs("art"))
    missing = []
    omitted = {
        v["blob"]
        for v in items.values()
        if v.get("access") == "restricted"
        or (not include_data and v["kind"] in ("dataset", "model"))
    }
    blobs = {}
    for h in {v["blob"] for v in items.values()}:
        if h in omitted:
            missing.append(h)
            continue
        try:
            blobs[h] = b64(p.raw(h))
        except FileNotFoundError:
            missing.append(h)
    with p.db() as d:
        receipts = [
            parse(row[0])
            for row in d.execute(
                "SELECT receipt FROM events WHERE receipt IS NOT NULL AND kind IN ('start','end','claim','segment') ORDER BY n"
            )
        ]
    ids = {digest(c) for c in selected}
    proofs = []
    for rc in receipts:
        h = verify_batch(rc, p.cfg["trust"])
        if h["run"] in rids or h["digest"] in ids:
            proofs.append(rc)
    m = dict(
        schema=V,
        project=p.id,
        stream=p.stream,
        device=p.public,
        exported_at=now(),
        claims=selected,
        runs=runs,
        artifacts=items,
        missing=sorted(missing),
        receipts=proofs,
        anonymous_index=anonymous,
        capture_gaps=list(p.status().gaps),
    )
    return dict(manifest=m, blobs=blobs)


class Review:
    def __init__(self, bundle, *, trust):
        if not isinstance(bundle, dict):
            ensure(Path(bundle).stat().st_size < MAX, "oversize")
            bundle = read(bundle)
        self.trust = trust_dict(trust)
        ensure(
            set(bundle) <= {"manifest", "index", "blobs"}, "unexpected bundle fields"
        )
        self.m = m = bundle["manifest"]
        self.root = digest(m)
        self.index = None
        self.found = {}
        self.blobs = blobs = bundle["blobs"]
        self.items = a = m["artifacts"]
        ensure(m["schema"] == V and m["claims"], "invalid format")
        ids = [c["id"] for c in m["claims"]]
        ensure(len(set(ids)) == len(ids), "duplicate claims")
        for c in m["claims"]:
            ensure(
                c["runs"]
                and len(set(c["runs"])) == len(c["runs"])
                and set(c["runs"]) <= m["runs"].keys(),
                "missing runs",
            )
        for i, v in a.items():
            ensure(i == digest(v) and set(v["parents"]) <= a.keys(), "invalid lineage")
            check_hash(v["blob"])
        hashes = {v["blob"] for v in a.values()}
        ensure(
            set(blobs) <= hashes and sorted(hashes - set(blobs)) == m["missing"],
            "missing or additional blobs",
        )
        for i, b in blobs.items():
            ensure(sha(un64(b)) == i, "content differs")
        ensure(
            set(m["runs"]) == {i for c in m["claims"] for i in c["runs"]},
            "unclaimed run",
        )
        for key, r in m["runs"].items():
            ensure(set(r["output_info"]) == set(r["outputs"]), "output index")
            for path, ref in r["outputs"].items():
                ensure(
                    canon(r["output_info"][path]) == canon(asdict(artifact(a[ref]))),
                    "output metadata mismatch",
                )
            ensure(key == r["id"] and set(tree_refs(r)) <= a.keys(), "run graph")
            ensure(a[r["snapshot"]]["kind"] == "snapshot", "no snapshot")
            for name, i in r["outputs"].items():
                ensure(
                    a[i]["name"] == name
                    and a[i]["run"] == key
                    and a[i]["kind"] == "output"
                    and set([r["snapshot"], *r["inputs"].values(), *r["calls"]])
                    <= set(a[i]["parents"]),
                    "output mismatch",
                )
            if a[r["snapshot"]]["blob"] in blobs:
                files = parse(self.raw(r["snapshot"]))
                ensure(
                    sorted(files.values()) == a[r["snapshot"]]["parents"],
                    "snapshot mismatch",
                )
                for name, i in files.items():
                    ensure(a[i]["name"] == safe(name), "path mismatch")
                if "scope" in r:
                    plan = r["scope"]
                    ensure(
                        set(files) == set(plan["files"])
                        and plan["options"]["entry"] in files,
                        "scope and snapshot differ",
                    )
                    ensure(
                        all(
                            a[i]["blob"] == plan["files"][name]["sha256"]
                            for name, i in files.items()
                        ),
                        "changed scan manifest",
                    )
            prev = None
            for pos, block in enumerate(r.get("segments", [])):
                item = a[block]
                ensure(
                    item["kind"] == "segment"
                    and item["run"] == key
                    and item["position"] == pos
                    and item["previous"] == prev,
                    "broken event sequence",
                )
                prev = block
                if item["blob"] in blobs:
                    events = parse(self.raw(block))
                    refs = set()
                    for e in events:
                        ensure(
                            type(e["ns"]) is int
                            and isinstance(e["op"], str)
                            and isinstance(e["source"], str),
                            "event format",
                        )
                        if "path" in e:
                            safe(e["path"])
                        if "version" in e:
                            v = a[e["version"]]
                            ensure(
                                v["kind"] == "version" and v["run"] == key,
                                "foreign file version",
                            )
                            refs.add(e["version"])
                    ensure(sorted(refs) == item["parents"], "segment references")
        self.print_results = {}
        self.witnessed = {}
        self.commitments = {}
        previous = {}
        active = {}
        seq = 0
        self.ends = set()
        self.starts = set()
        self.bound = set()
        self.seq = set()
        for rc in m["receipts"]:
            h = verify_batch(rc, self.trust)
            ensure(
                h["seq"] not in self.seq
                and h["project"] == m["project"]
                and h["stream"] == m["stream"]
                and rc["record"]["body"]["device"] == m["device"],
                "foreign receipt",
            )
            ensure(h["seq"] > seq, "out of order receipts")
            seq = h["seq"]
            self.seq.add(h["seq"])
            if h["kind"] == "segment":
                blocks = m["runs"][h["run"]]["segments"]
                idx = self.witnessed.setdefault(h["run"], [])
                ensure(
                    len(idx) < len(blocks) and h["digest"] == digest(blocks[len(idx)]),
                    "wrong segment receipt",
                )
                rid = h["run"]
                pos = len(idx)
                body = rc["record"]["body"]
                block = a[blocks[pos]]
                expected = dict(
                    position=pos,
                    previous=digest(blocks[pos - 1]) if pos else None,
                    challenge=block["challenge"],
                )
                status = commitment_status(previous[rid], block["challenge"])
                if "content" in h["link"]:
                    from .core import temp_content

                    ensure(m["runs"][rid].get("platform_temp"), "wrong TEMP mode")
                    if block["challenge"]:
                        active[rid] = block["challenge"]
                    else:
                        ensure(
                            active.get(rid) and active[rid] == block["temp_id"],
                            "no authorized TEMP",
                        )
                        expected["append"] = block["temp_id"]
                    ensure(active[rid] == block["temp_id"], "wrong TEMP id")
                    check_hash(body["ciphertext"])
                    expected["content"] = check_hash(h["link"]["content"])
                    refs = block["parents"]
                    if all(a[i]["blob"] in blobs for i in [blocks[pos], *refs]):
                        versions = {i: blobs[a[i]["blob"]] for i in refs}
                        payload = temp_content(
                            blocks[pos], block, self.raw(blocks[pos]), versions
                        )
                        ensure(
                            sha(payload) == expected["content"],
                            "sealed content mismatch",
                        )
                    status = "SEALED" if block["challenge"] else "APPENDED"
                else:
                    active.pop(rid, None)
                ensure(
                    rid in self.starts - self.ends and h["link"] == expected,
                    "segment challenge binding",
                )
                ensure(status == body["commitment"], "incorrect authorization")
                previous[rid] = body
                self.commitments.setdefault(rid, []).append(status)
                idx.append(body["received"])
            elif h["kind"] == "claim":
                ensure(h["digest"] in {digest(c) for c in m["claims"]}, "changed claim")
                self.bound.add(h["digest"])
            elif h["kind"] in ("start", "end"):
                run = m["runs"][h["run"]]
                if h["kind"] == "start":
                    keys = (
                        "id",
                        "snapshot",
                        "command",
                        "seed",
                        "expected",
                        "inputs",
                        "environment",
                        "api",
                        "started",
                    )
                    if "platform_temp" in run:
                        keys += ("platform_temp",)
                    if "scope" in run:
                        keys += ("scope",)
                    if "print_spec" in run:
                        keys += ("print_spec",)
                    ensure(
                        h["digest"] == digest({k: run[k] for k in keys}),
                        "changed start",
                    )
                    ensure(h["run"] not in self.starts, "repeated start")
                    self.starts.add(h["run"])
                    previous[h["run"]] = rc["record"]["body"]
                else:
                    ensure(h["digest"] == digest(run), "changed run")
                    if "segments" in run:
                        ensure(
                            h["run"] in self.starts - self.ends
                            and len(run["segments"])
                            == len(self.witnessed.get(h["run"], [])),
                            "incomplete signed recording",
                        )
                    self.ends.add(h["run"])
            else:
                raise ValueError("unexpected receipt")
        if "index" in bundle:
            self.index = verify_sig(self.trust["verify"], bundle["index"], "submission")
            ensure(
                self.index["digest"] == self.root
                and self.index["project"] == m["project"],
                "submission changed",
            )

    def raw(self, i):
        return un64(self.blobs[self.items[i]["blob"]])

    def checkpoints(self, run):
        rid = refid(run)
        times = self.witnessed.get(rid, [])
        statuses = self.commitments.get(rid, [])
        return [
            dict(
                position=i,
                block=block,
                temp_id=self.items[block].get("temp_id"),
                received=times[i] if i < len(times) else None,
                commitment=statuses[i] if i < len(statuses) else "PENDING",
            )
            for i, block in enumerate(self.m["runs"][rid].get("segments", []))
        ]

    def seal_status(self, run):
        """Status of the exact selected bytes, independent of experimental truth."""
        rid = refid(run)
        checks = self.checkpoints(rid)
        if not checks:
            return "NO_SEGMENTS"
        if (
            not self.index
            or rid not in self.starts & self.ends
            or any(not e["received"] for e in checks)
        ):
            return "PENDING"
        expected = (
            "SEALED" if self.m["runs"][rid].get("platform_temp") else "COUNTERSIGNED"
        )
        if any(e["commitment"] not in (expected, "APPENDED") for e in checks):
            return "UNANCHORED"
        if not all(
            digest(c) in self.bound for c in self.m["claims"] if rid in c["runs"]
        ):
            return "PENDING"
        refs = ancestors(tree_refs(self.m["runs"][rid]), self.items)
        if any(v["blob"] not in self.blobs for v in refs.values()):
            return "INCOMPLETE"
        return (
            "APPENDED"
            if any(e["commitment"] == "APPENDED" for e in checks)
            else expected
        )

    def verify_print(
        self,
        run,
        *,
        expected_start,
        cli=None,
        expected_source=None,
        expected_stdout=None,
    ):
        from .printproof import verify_run

        rid = refid(run)
        self.print_results.pop(rid, None)
        result = verify_run(
            self, rid, cli, expected_start, expected_source, expected_stdout
        )
        self.print_results[rid] = dict(result)
        return result

    def timeline(self, run):
        rid = refid(run)
        marks = self.checkpoints(rid)
        i = 0
        for n, block in enumerate(self.m["runs"][rid].get("segments", [])):
            for e in parse(self.raw(block)):
                i += 1
                yield dict(
                    e,
                    ordinal=i,
                    segment=n,
                    received=marks[n]["received"],
                    commitment=marks[n]["commitment"],
                )

    def files_at(self, run, at):
        record = self.m["runs"][refid(run)]
        files = parse(self.raw(record["snapshot"]))
        files.update(record["inputs"])
        for path in record["expected"]:
            files.pop(path, None)
        last = 0
        for e in self.timeline(run):
            if e["ordinal"] > at:
                break
            last = e["ordinal"]
            path = e.get("path")
            if path and e["op"] in ("delete", "unavailable"):
                files.pop(path, None)
            elif path and "version" in e and e["op"] != "compile":
                files[path] = e["version"]
        ensure(at == last, "event out of range")
        return files

    def restore_at(self, run, at, *, into):
        from .core import write

        files = self.files_at(run, at)
        target = Path(into).resolve()
        for name, i in files.items():
            safe(name)
            ensure(self.items[i]["blob"] in self.blobs, "missing file")
        target.mkdir(parents=True, exist_ok=False)
        for name, i in files.items():
            write(target / name, self.raw(i))
        return target

    def html(self, path):
        from .viewer import render

        return render(self, path)

    def inspect(self, ref):
        if ref in self.items:
            return self.items[ref]
        if ref in self.m["runs"]:
            return self.m["runs"][ref]
        return self.claim(ref)

    def claim(self, cid):
        for c in self.m["claims"]:
            if c["id"] == cid:
                return c
        raise KeyError(cid)

    def lineage(self, claim_id):
        refs = [
            i
            for r in self.claim(claim_id)["runs"]
            for i in tree_refs(self.m["runs"][r])
        ]
        return [artifact(a) for a in ancestors(refs, self.items).values()]

    def diff(self, before, after, *, key=None):
        def get(x):
            return self.raw(self.m["runs"][x]["snapshot"] if x in self.m["runs"] else x)

        a, b = get(before), get(after)
        return delta(rows(a, key), rows(b, key)) if key else delta(parse(a), parse(b))

    def note(self, c, scope, v, reason):
        f = Finding(c["id"], scope, v, reason, tuple(c["runs"]))
        self.found[(c["id"], scope)] = f
        return f

    def verify(self, *, trust, scopes):
        ensure(trust_dict(trust) == self.trust, "trust mismatch")
        for c in self.m["claims"]:
            runs = [self.m["runs"][k] for k in c["runs"]]
            signed = (
                set(c["runs"]) <= (self.starts & self.ends) and digest(c) in self.bound
            )
            signed = signed and all(
                len(self.witnessed.get(r["id"], [])) == len(r.get("segments", []))
                for r in runs
            )
            intact = not any(i.digest not in self.blobs for i in self.lineage(c["id"]))
            for s in scopes:
                yes = False
                reason = "independent evidence required"
                if s == "lineage":
                    yes = intact and all(
                        not r["gaps"]
                        and r["state"] == "succeeded"
                        and r["exit_code"] == 0
                        and bool(r["command"])
                        and (
                            c["rule"] == "record@1"
                            or c["field"].split("#/", 1)[0] in r["outputs"]
                        )
                        and set(r["expected"]) == set(r["outputs"])
                        for r in runs
                    )
                    reason = (
                        "declared dependencies present"
                        if yes
                        else "missing evidence, execution gap or failed run"
                    )
                elif s == "integrity":
                    yes = bool(signed and intact and self.index)
                    reason = (
                        "signed manifest + start/end and claim receipts"
                        if yes
                        else "missing submission, content or event receipts"
                    )
                elif s == "time":
                    reason = "receipt time only; execution time unverified"
                elif s == "execution":
                    reason = "local recording is not independent execution evidence"
                elif s == "score" and c["rule"] == "record@1":
                    reason = "no numeric claim"
                elif s == "score" and not c.get("reference"):
                    self.recalculate(
                        c["id"], policy={"rule": c["rule"], "field": c["field"]}
                    )
                    continue
                elif s not in ("score", "source"):
                    raise ValueError("unknown scope")
                self.note(c, s, "VERIFIED" if yes else "UNVERIFIED", reason)
        return self.report()

    def recalculate(self, claim_id, *, policy):
        c = self.claim(claim_id)
        p = read(policy) if not isinstance(policy, dict) else policy

        def score(v, reason):
            return self.note(c, "score", v, reason)

        try:
            ensure(
                p["rule"] == c["rule"]
                and p.get("field", c["field"]) == c["field"]
                and p.get("reference") == c.get("reference"),
                "policy mismatch",
            )
            expected = number(c["value"])
            values = []
            same = []
            reported = []
            for rid in c["runs"]:
                r = self.m["runs"][rid]
                ensure(
                    r["state"] == "succeeded" and r["exit_code"] == 0, "run incomplete"
                )
                name, path = c["field"].split("#/", 1)
                output = parse(self.raw(r["outputs"][name]))
                for part in path.split("/"):
                    output = output[part]
                ensure(type(output) in (int, float), "non-numeric output")
                reported.append(number(output))
                if c["rule"] in ("exact-match@1", "accuracy@1"):
                    pred = labels(
                        self.raw(r["outputs"][p.get("predictions", "predictions.csv")]),
                        "prediction",
                    )
                    data = [
                        i
                        for i in r["inputs"].values()
                        if self.items[i]["kind"] == "dataset"
                    ]
                    ensure(len(data) == 1, "ambiguous data")
                    local = self.raw(data[0])
                    if c.get("reference") or p.get("csv"):
                        ensure(p.get("csv"), "independent reference required")
                        raw = Path(p["csv"]).read_bytes()
                        same.append(raw == local)
                    else:
                        raw = local
                    test = labels(raw)
                    ensure(test.keys() == pred.keys(), "missing or extra sample id")
                    values.append(
                        Fraction(100 * sum(pred[k] == test[k] for k in test), len(test))
                    )
                elif c["rule"] == "mean-json@1":
                    ensure(not c.get("reference"), "unsupported source binding")
                    values.append(reported[-1])
                else:
                    raise ValueError("unknown rule")
            recorded = sum(reported) / len(reported)
            self.note(
                c,
                "reported",
                "VERIFIED" if recorded == expected else "CONTRADICTED",
                f"output field: {recorded} vs claim {expected}",
            )
            if same:
                self.note(
                    c,
                    "source",
                    "VERIFIED" if all(same) else "CONTRADICTED",
                    "input bytes match reference"
                    if all(same)
                    else "input differs from reference",
                )
            actual = sum(values) / len(values)
            basis = (
                ("reference labels" if same else "submitted data")
                if c["rule"] != "mean-json@1"
                else "declared JSON values"
            )
            return score(
                "VERIFIED" if actual == expected else "CONTRADICTED",
                f"{basis}: {actual} vs claim {expected}",
            )
        except (
            OSError,
            IndexError,
            ValueError,
            TypeError,
            KeyError,
            InvalidOperation,
            OverflowError,
            csv.Error,
        ):
            if c.get("reference"):
                self.note(c, "source", "UNVERIFIED", "reference or input unavailable")
            return score(
                "UNVERIFIED", "missing, unsupported or inconsistent inputs/policy"
            )

    def replay(self, run_id, *, sandbox, allow_execution=False, network=False):
        from .replay import replay_run

        ensure(
            allow_execution and not network,
            "explicit offline isolated execution required",
        )
        return replay_run(self, self.m["runs"][run_id], sandbox)

    def report(self):
        return Report(
            list(self.found.values()),
            self.m["missing"] + self.m.get("capture_gaps", []),
        )


def review(bundle, *, trust):
    return Review(bundle, trust=trust)
