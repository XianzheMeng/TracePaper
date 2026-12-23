"""Small-team witness service. The server never executes author code."""

import argparse
import re
import secrets
import sqlite3

from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, abort, g, jsonify, request
from nacl.exceptions import CryptoError
from nacl.public import PrivateKey
from nacl.secret import SecretBox
from nacl.signing import SigningKey, VerifyKey
from werkzeug.exceptions import HTTPException

from .core import (
    MAX,
    commitment_status,
    ZERO,
    b64,
    canon,
    check_hash,
    digest,
    ensure,
    now,
    parse,
    read,
    save,
    sha,
    sign,
    uid,
    un64,
    unseal,
    verify_sig,
    write,
)

SQL = """
CREATE TABLE IF NOT EXISTS heads(stream TEXT,run TEXT,position INTEGER,previous TEXT,nonce TEXT,closed INTEGER,PRIMARY KEY(stream,run));
CREATE TABLE IF NOT EXISTS accounts(token TEXT PRIMARY KEY,owner TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS projects(id TEXT PRIMARY KEY,owner TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS streams(id TEXT PRIMARY KEY,project TEXT,device TEXT);
CREATE TABLE IF NOT EXISTS active_temp(stream TEXT,run TEXT,grant_id TEXT,PRIMARY KEY(stream,run));
CREATE TABLE IF NOT EXISTS outgoing(stream TEXT,n INTEGER,ciphertext BLOB,PRIMARY KEY(stream,n));
CREATE TABLE IF NOT EXISTS batches(stream TEXT,n INTEGER,hash TEXT,receipt TEXT,PRIMARY KEY(stream,n));
CREATE TABLE IF NOT EXISTS submissions(id TEXT PRIMARY KEY,project TEXT,hash TEXT,prior TEXT UNIQUE,idx TEXT,UNIQUE(project,hash));
CREATE TABLE IF NOT EXISTS grants(id TEXT PRIMARY KEY,sub TEXT,token TEXT,expires REAL,role TEXT,revoked INTEGER DEFAULT 0);

"""


def connect(state):
    db = sqlite3.connect(Path(state) / "registry.db", timeout=15)
    db.row_factory = sqlite3.Row
    return db


def new_account(state):
    key = secrets.token_urlsafe(36)
    db = connect(state)
    with db:
        db.execute(
            "INSERT INTO accounts VALUES(?,?)", (sha(key.encode()), uid("owner"))
        )
    db.close()
    return key


def initialize(state):
    state = Path(state)
    state.mkdir(parents=True, exist_ok=False, mode=0o700)
    write(state / "temp.key", secrets.token_bytes(SecretBox.KEY_SIZE))
    sk = SigningKey.generate()
    dk = PrivateKey.generate()
    save(state / "private.json", dict(sign=b64(bytes(sk)), box=b64(bytes(dk))))
    public = dict(
        kid=sha(bytes(sk.verify_key))[:24],
        verify=b64(bytes(sk.verify_key)),
        box=b64(bytes(dk.public_key)),
    )
    save(state / "trust.json", public)
    db = connect(state)
    db.executescript("PRAGMA journal_mode=WAL;" + SQL)
    db.close()
    (state / "archives").mkdir()
    write(state / "owner.token", new_account(state).encode())
    return public


def ident(text):
    ensure(
        isinstance(text, str)
        and re.fullmatch("[a-zA-Z0-9_.:-]{1,120}", text)
        and ".." not in text,
        "invalid identifier",
    )
    return text


def create_app(state):
    state = Path(state)
    db = connect(state)
    db.executescript(SQL)
    db.close()
    keys = read(state / "private.json")
    trust = read(state / "trust.json")
    ensure(
        (state / "temp.key").is_file(),
        "use a fresh 0.5 state or restore the matching TEMP key",
    )
    box = SecretBox((state / "temp.key").read_bytes())
    sk = SigningKey(un64(keys["sign"]))
    ensure(
        b64(bytes(sk.verify_key)) == trust["verify"]
        and b64(bytes(PrivateKey(un64(keys["box"])).public_key)) == trust["box"],
        "server key mismatch",
    )
    app = Flask(__name__, static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = MAX

    def one(query, *args):
        return g.db.execute(query, args).fetchone()

    def owner():
        if not g.owner:
            abort(403)
        return g.owner

    def project(pid):
        if not one("SELECT id FROM projects WHERE id=? AND owner=?", pid, owner()):
            abort(403)

    def stream(sid):
        row = one("SELECT * FROM streams WHERE id=?", sid)
        if not row:
            abort(404)
        project(row["project"])
        return row

    def submission(sid, manage=False):
        r = one("SELECT * FROM submissions WHERE id=?", sid)
        if not r:
            abort(404)
        if g.owner:
            project(r["project"])
        elif manage or g.sub != sid:
            abort(403)
        return r

    def body():
        ensure(request.is_json, "use application/json")
        data = parse(request.get_data())
        ensure(isinstance(data, dict), "expected object")
        return data

    @app.before_request
    def authorize():
        if request.path in (
            "/",
            "/example",
            "/demo/scope",
            "/demo/print",
            "/demo/rapid",
            "/demo/offline",
        ) or request.path.startswith("/v1/keys/"):
            return
        token = request.headers.get("Authorization", "")
        if not token.startswith("Bearer "):
            abort(401)
        g.db = connect(state)
        if request.method != "GET":
            g.db.execute("BEGIN IMMEDIATE")
        hashed = sha(token[7:].encode())
        account = one("SELECT * FROM accounts WHERE token=?", hashed)
        grant = one(
            "SELECT * FROM grants WHERE token=? AND revoked=0 AND expires>?",
            hashed,
            datetime.now(timezone.utc).timestamp(),
        )
        if not account and not grant:
            abort(401)
        g.owner = account["owner"] if account else None
        g.sub = grant["sub"] if grant else None

    @app.after_request
    def finish(response):
        if "db" in g and response.status_code < 400:
            g.db.commit()
        response.headers.update(
            {
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": "default-src 'none'; connect-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
            }
        )
        return response

    @app.teardown_request
    def close(_):
        if "db" in g:
            g.db.close()

    @app.errorhandler(Exception)
    def handle(ex):
        if isinstance(ex, HTTPException):
            return jsonify(error=ex.name), ex.code
        if isinstance(ex, sqlite3.IntegrityError):
            return jsonify(error="conflict"), 409
        if isinstance(
            ex,
            (
                CryptoError,
                ValueError,
                TypeError,
                KeyError,
                AttributeError,
                IndexError,
                OverflowError,
                RecursionError,
            ),
        ):
            return jsonify(error="invalid or unauthenticated data"), 400
        app.logger.exception("internal failure")
        return jsonify(error="service failure"), 500

    @app.get("/")
    def dashboard():
        return (Path(__file__).parent / "dashboard.html").read_text(encoding="utf8")

    @app.get("/example")
    def example():
        return dict(
            scope=(state / "demo-scope.html").is_file(),
            proof=(state / "demo-print.html").is_file(),
            demos=all(
                (state / ("demo-" + x + ".html")).is_file()
                for x in ("rapid", "offline")
            ),
        )

    @app.get("/demo/<name>")
    def demo(name):
        if name not in ("rapid", "offline", "print", "scope"):
            abort(404)
        path = state / ("demo-" + name + ".html")
        if not path.is_file():
            abort(404)
        return path.read_text("utf8")

    @app.get("/v1/keys/<kid>")
    def key(kid):
        if kid not in {"current", trust["kid"]}:
            abort(404)
        return trust

    @app.post("/v1/projects")
    def create():
        pid = ident(body()["project_id"])
        g.db.execute("INSERT OR IGNORE INTO projects VALUES(?,?)", (pid, owner()))
        project(pid)
        return dict(project_id=pid)

    @app.post("/v1/projects/<pid>/streams")
    def register(pid):
        project(pid)
        b = body()
        sid = ident(b["stream_id"])
        VerifyKey(un64(b["device"]))
        g.db.execute(
            "INSERT OR IGNORE INTO streams VALUES(?,?,?)", (sid, pid, b["device"])
        )
        row = stream(sid)
        if row["project"] != pid or row["device"] != b["device"]:
            abort(409)
        return dict(
            stream_id=sid,
            next_seq=one("SELECT count(*)+1 FROM batches WHERE stream=?", sid)[0],
        )

    @app.post("/v1/streams/<sid>/batches")
    def receive(sid):
        row = stream(sid)
        request_data = body()
        data = request_data["sealed"]
        ensure(len(data) < 16384, "oversize event")
        event = parse(unseal(keys["box"], un64(data)))
        h = verify_sig(row["device"], event, "device")
        ensure(
            set(h) - ({"link"} if h.get("kind") == "segment" else set())
            == {
                "project",
                "stream",
                "seq",
                "prev",
                "kind",
                "run",
                "digest",
                "observed_at",
            },
            "unknown header",
        )
        ensure(h["project"] == row["project"] and h["stream"] == sid, "wrong stream")
        n = h["seq"]
        ensure(
            type(n) == int
            and n >= 1
            and h["kind"]
            in [
                "snapshot",
                "tick",
                "start",
                "end",
                "claim",
                "data",
                "failed",
                "segment",
            ],
            "bad header",
        )
        check_hash(h["digest"])
        if h["run"]:
            ident(h["run"])
        datetime.fromisoformat(h["observed_at"])
        old = one("SELECT * FROM batches WHERE stream=? AND n=?", sid, n)
        if old:
            if old["hash"] != digest(event):
                abort(409)
            return parse(old["receipt"])
        last = one("SELECT * FROM batches WHERE stream=? ORDER BY n DESC LIMIT 1", sid)
        if n != (last["n"] + 1 if last else 1) or h["prev"] != (
            last["hash"] if last else ZERO
        ):
            abort(409)
        received = now()
        extra = {}
        if h["kind"] in {"start", "segment", "end"}:
            run = ident(h["run"])
            nonce = secrets.token_hex(32)
            head = one("SELECT * FROM heads WHERE stream=? AND run=?", sid, run)
            if h["kind"] == "start":
                if head:
                    abort(409)
                g.db.execute(
                    "INSERT INTO heads VALUES(?,?,0,NULL,?,0)", (sid, run, nonce)
                )
                extra["next"] = nonce
            elif not head or head["closed"]:
                abort(409)
            elif h["kind"] == "end":
                g.db.execute(
                    "DELETE FROM active_temp WHERE stream=? AND run=?", (sid, run)
                )
                g.db.execute(
                    "UPDATE heads SET closed=1,nonce=NULL WHERE stream=? AND run=?",
                    (sid, run),
                )
            else:
                link = h["link"]
                ensure(
                    set(link) - {"content", "append"}
                    == {"position", "previous", "challenge"}
                    and type(link["position"]) is int,
                    "invalid link",
                )
                if (
                    link["position"] != head["position"]
                    or link["previous"] != head["previous"]
                ):
                    abort(409)
                extra["commitment"] = commitment_status(
                    dict(next=head["nonce"]), link["challenge"]
                )
                if "append" in link:
                    active = one(
                        "SELECT grant_id FROM active_temp WHERE stream=? AND run=?",
                        sid,
                        run,
                    )
                    ensure(
                        active
                        and link["challenge"] is None
                        and "content" in link
                        and active[0] == check_hash(link["append"]),
                        "wrong TEMP append",
                    )
                else:
                    g.db.execute(
                        "DELETE FROM active_temp WHERE stream=? AND run=?", (sid, run)
                    )
                if "content" in link:
                    ensure(
                        link["challenge"] is not None or "append" in link,
                        "missing TEMP authorization",
                    )
                    if link["challenge"]:
                        g.db.execute(
                            "INSERT INTO active_temp VALUES(?,?,?)",
                            (sid, run, link["challenge"]),
                        )
                    raw = unseal(keys["box"], un64(request_data["temp"]))
                    ensure(
                        sha(raw) == check_hash(link["content"]), "TEMP content mismatch"
                    )
                    cipher = bytes(box.encrypt(raw))
                    g.db.execute("INSERT INTO outgoing VALUES(?,?,?)", (sid, n, cipher))
                    extra.update(
                        ciphertext=sha(cipher),
                        commitment="APPENDED" if "append" in link else "SEALED",
                    )
                extra["next"] = nonce
                g.db.execute(
                    "UPDATE heads SET position=position+1,previous=?,nonce=? WHERE stream=? AND run=?",
                    (h["digest"], nonce, sid, run),
                )
        r = sign(
            sk,
            "witness",
            dict(
                device=row["device"],
                kid=trust["kid"],
                event=event,
                received=received,
                **extra,
            ),
        )
        g.db.execute(
            "INSERT INTO batches VALUES(?,?,?,?)",
            (sid, n, digest(event), canon(r).decode()),
        )
        return r

    @app.route("/v1/streams/<sid>/temp/<int:n>", methods=["GET", "DELETE", "POST"])
    def temp(sid, n):
        stream(sid)
        batch = one("SELECT receipt FROM batches WHERE stream=? AND n=?", sid, n)
        if not batch:
            abort(404)
        receipt = parse(batch[0])["record"]["body"]
        if "ciphertext" not in receipt:
            abort(404)
        if request.method == "GET":
            row = one("SELECT ciphertext FROM outgoing WHERE stream=? AND n=?", sid, n)
            if not row:
                abort(404)
            return dict(ciphertext=b64(row[0]))
        if request.method == "DELETE":
            ensure(
                body()["ciphertext"] == receipt["ciphertext"], "invalid acknowledgement"
            )
            g.db.execute("DELETE FROM outgoing WHERE stream=? AND n=?", (sid, n))
            return "", 204
        cipher = un64(body()["ciphertext"])
        ensure(sha(cipher) == receipt["ciphertext"], "wrong TEMP")
        return dict(content=b64(box.decrypt(cipher)))

    @app.get("/v1/streams/<sid>/receipts/<int:n>")
    def receipt(sid, n):
        stream(sid)
        r = one("SELECT receipt FROM batches WHERE stream=? AND n=?", sid, n)
        return parse(r[0]) if r else abort(404)

    @app.post("/v1/submissions")
    def submit():
        b = body()
        pid = b["project_id"]
        project(pid)
        root = check_hash(b["digest"])
        prior = b.get("previous")
        rev = 1
        if prior:
            old = submission(prior, True)
            ensure(old["project"] == pid, "wrong parent")
            rev = (
                verify_sig(trust["verify"], parse(old["idx"]), "submission")["revision"]
                + 1
            )
        existing = one(
            "SELECT * FROM submissions WHERE project=? AND hash=?", pid, root
        )
        if existing:
            if existing["prior"] != prior:
                abort(409)
            return parse(existing["idx"])
        sid = uid("sub")
        idx = sign(
            sk,
            "submission",
            dict(
                id=sid,
                project=pid,
                revision=rev,
                previous=prior,
                digest=root,
                indexed_at=now(),
                anonymous=bool(b.get("anonymous", True)),
            ),
        )
        g.db.execute(
            "INSERT INTO submissions VALUES(?,?,?,?,?)",
            (sid, pid, root, prior, canon(idx).decode()),
        )
        return idx

    @app.get("/v1/submissions/<sid>/index")
    def index(sid):
        return parse(submission(sid)["idx"])

    @app.post("/v1/submissions/<sid>/grants")
    def grant(sid):
        submission(sid, True)
        b = body()
        role = b.get("role", "reviewer")
        ensure(role in ("editor", "reviewer"), "bad role")
        expiry = datetime.fromisoformat(b["expires_at"])
        ensure(expiry.tzinfo and expiry > datetime.now(timezone.utc), "expired")
        gid = uid("grant")
        token = gid + "." + secrets.token_urlsafe(32)
        g.db.execute(
            "INSERT INTO grants VALUES(?,?,?,?,?,0)",
            (gid, sid, sha(token.encode()), expiry.timestamp(), role),
        )
        return dict(token=token)

    @app.delete("/v1/grants/<gid>")
    def revoke(gid):
        record = one("SELECT * FROM grants WHERE id=?", gid)
        if not record:
            abort(404)
        submission(record["sub"], True)
        g.db.execute("UPDATE grants SET revoked=1 WHERE id=?", (gid,))
        return "", 204

    @app.route("/v1/submissions/<sid>/archive", methods=["PUT", "GET"])
    def archive(sid):
        row = submission(sid, request.method == "PUT")
        path = state / "archives" / row["id"]
        if request.method == "PUT":
            raw = request.get_data()
            ensure(raw and len(raw) < MAX, "empty or oversized archive")
            if path.exists():
                if sha(path.read_bytes()) != sha(raw):
                    abort(409)
            else:
                write(path, raw)
            return dict(id=sid, sha256=sha(raw))
        if not path.is_file():
            abort(404)
        from flask import send_file

        return send_file(
            path.resolve(),
            as_attachment=True,
            download_name=sid + ".trace",
            mimetype="application/octet-stream",
        )

    @app.get("/v1/overview")
    def overview():
        subs = [
            parse(r[0])["record"]["body"]
            for r in g.db.execute(
                "SELECT s.idx FROM submissions s JOIN projects p ON p.id=s.project WHERE p.owner=? OR s.id=? ORDER BY s.rowid DESC LIMIT 80",
                (g.owner, g.sub),
            )
        ]
        for sub in subs:
            sub["archived"] = (state / "archives" / sub["id"]).is_file()
        receipts = [
            parse(r[0])["record"]["body"]
            for r in g.db.execute(
                "SELECT b.receipt FROM batches b JOIN streams s ON s.id=b.stream JOIN projects p ON p.id=s.project WHERE p.owner=? ORDER BY b.rowid DESC LIMIT 40",
                (g.owner,),
            )
        ]
        return dict(
            submissions=subs, receipts=receipts, owner=bool(g.owner), kid=trust["kid"]
        )

    return app


def main():
    p = argparse.ArgumentParser()
    p.add_argument("action", choices=["init", "serve", "account"])
    p.add_argument("--state", required=True, type=Path)
    p.add_argument("--port", type=int, default=8765)
    a = p.parse_args()
    if a.action == "init":
        print("Public key ID", initialize(a.state)["kid"])
        print(
            "Keep private.json and owner.token private. Distribute trust.json independently."
        )
    elif a.action == "account":
        print(new_account(a.state))
    else:
        from waitress import serve

        print(f"http://127.0.0.1:{a.port}/", flush=True)
        serve(
            create_app(a.state),
            host="127.0.0.1",
            port=a.port,
            max_request_body_size=MAX,
        )


if __name__ == "__main__":
    main()
