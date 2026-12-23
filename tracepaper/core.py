"""Shared, versioned formats. The server and agent never share signing keys."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath

from nacl.public import PrivateKey, PublicKey, SealedBox
from nacl.signing import VerifyKey

V = "tracepaper/0.4"
ZERO = "0" * 64
MAX = 48 * 1024 * 1024


def ensure(ok, message):
    if not ok:
        raise ValueError(message)


def now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def uid(prefix):
    return prefix + "_" + secrets.token_hex(12)


def canon(x):
    return json.dumps(
        x, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode()


def unique(pairs):
    obj = dict(pairs)
    ensure(len(obj) == len(pairs), "duplicate JSON keys")
    return obj


def parse(data):
    return json.loads(
        data,
        object_pairs_hook=unique,
        parse_constant=lambda _: ensure(False, "invalid number"),
    )


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(x):
    return sha(canon(x))


def b64(raw):
    return base64.b64encode(raw).decode()


def un64(s):
    return base64.b64decode(s, validate=True)


def read(path):
    return parse(Path(path).read_bytes())


def write(path, raw, *, replace=False):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name("." + secrets.token_hex(10) + ".part")
    try:
        with os.fdopen(
            os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb"
        ) as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        if replace:
            os.replace(tmp, path)
        else:
            os.link(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)
    return path


def save(path, x, **kw):
    return write(path, canon(x), **kw)


def safe(name):
    ensure(
        isinstance(name, str)
        and name
        and not PureWindowsPath(name).drive
        and "\\" not in name
        and ":" not in name
        and "\0" not in name,
        "invalid relative path",
    )
    for part in name.split("/"):
        ensure(
            part not in ("", ".", "..")
            and part.rstrip(" .") == part
            and not PureWindowsPath(part).is_reserved()
            and part.lower() != ".tracepaper",
            "unsafe path",
        )
    return name


def check_hash(x):
    ensure(isinstance(x, str) and re.fullmatch("[0-9a-f]{64}", x), "bad digest")
    return x


def sign(key, domain, body):
    record = dict(schema=V, domain=domain, body=body)
    return dict(record=record, signature=b64(key.sign(canon(record)).signature))


def verify_sig(pub, envelope, domain):
    rec = envelope["record"]
    ensure(rec["schema"] == V and rec["domain"] == domain, "incorrect signature domain")
    VerifyKey(un64(pub)).verify(canon(rec), un64(envelope["signature"]))
    return rec["body"]


def seal(public, raw):
    return bytes(SealedBox(PublicKey(un64(public))).encrypt(raw))


def unseal(secret, raw):
    return SealedBox(PrivateKey(un64(secret))).decrypt(raw)


@dataclass(frozen=True)
class Artifact:
    id: str
    kind: str
    digest: str
    parents: tuple[str, ...] = ()
    access: str = "included"


@dataclass(frozen=True)
class Run:
    id: str
    state: str
    snapshot: str
    exit_code: int | None
    gaps: tuple[str, ...]
    outputs: dict = field(default_factory=dict)

    def output(self, path):
        return Artifact(**self.outputs[path])


@dataclass(frozen=True)
class Claim:
    id: str
    location: str
    statement: str
    revision: int


@dataclass(frozen=True)
class Finding:
    claim_id: str
    scope: str
    verdict: str
    basis: str
    refs: tuple[str, ...] = ()


@dataclass
class Report:
    findings: list[Finding]
    missing: list[str]

    def export(self, path):
        return save(path, asdict(self))


@dataclass(frozen=True)
class Sync:
    sealed: int
    pending: int
    conflicts: tuple[str, ...]
    gaps: tuple[str, ...]


@dataclass(frozen=True)
class Bundle:
    path: Path
    digest: str
    missing: tuple[str, ...]


@dataclass(frozen=True)
class Submission:
    id: str
    revision: int
    digest: str
    previous: str | None


def artifact(item):
    return Artifact(
        digest(item),
        item["kind"],
        item["blob"],
        tuple(item.get("parents", [])),
        item.get("access", "included"),
    )


def run_obj(r):
    return Run(
        r["id"],
        r["state"],
        r["snapshot"],
        r["exit_code"],
        tuple(r["gaps"]),
        r["output_info"],
    )


def claim_obj(c):
    return Claim(c["id"], c["location"], c["statement"], c["revision"])


def refid(x):
    return x if isinstance(x, str) else x.id


def trust_dict(trust):
    return read(trust) if isinstance(trust, (str, Path)) else trust


def verify_batch(receipt, trust):
    data = verify_sig(trust["verify"], receipt, "witness")
    header = verify_sig(data["device"], data["event"], "device")
    ensure(data["kid"] == trust["kid"], "wrong signing key")
    return header


def commitment_status(previous, challenge):
    """No client or server clock participates in authorization."""
    if challenge is None:
        return "UNANCHORED"
    ensure(check_hash(challenge) == previous["next"], "invalid challenge")
    return "COUNTERSIGNED"


def temp_content(block, meta, events, versions):
    return canon(
        dict(block=block, metadata=meta, events=b64(events), versions=versions)
    )


def verify_temp(raw, receipt, trust):
    h = verify_batch(receipt, trust)
    ensure(
        h["kind"] == "segment"
        and (h["link"]["challenge"] or h["link"].get("append"))
        and check_hash(receipt["record"]["body"]["ciphertext"]) == sha(raw),
        "TEMP seal mismatch",
    )
    return check_hash(h["link"]["content"])
