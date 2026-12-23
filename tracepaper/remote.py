from __future__ import annotations

import os
from urllib.parse import urlsplit

import requests

from .core import (
    Submission,
    canon,
    ensure,
    read,
    save,
    sha,
    trust_dict,
    verify_batch,
    verify_sig,
)


class Session:
    def __init__(self, server, *, trust, token):
        self.server = server.rstrip("/")
        url = urlsplit(self.server)
        ensure(
            not url.username
            and not url.password
            and not url.query
            and not url.fragment
            and (
                url.scheme == "https"
                or (
                    url.scheme == "http"
                    and url.hostname in {"127.0.0.1", "localhost", "::1"}
                )
            ),
            "use HTTPS or loopback",
        )
        self.trust = trust_dict(trust)
        self.token = token
        ensure(self.trust and token, "provide independent trust file and access token")

    def request(self, method, path, payload=None):
        ensure(self.token, "logged out")
        response = requests.request(
            method,
            self.server + "/v1/" + path,
            json=payload,
            headers={"Authorization": "Bearer " + self.token},
            timeout=(3, 12),
            allow_redirects=False,
        )
        if response.status_code >= 500:
            raise requests.ConnectionError("server unavailable")
        if not 200 <= response.status_code < 300:
            raise ValueError(f"{response.status_code}: {response.text[:200]}")
        return response.json() if response.content else None

    def connect(self, project, *, remote_id=None):
        project.attach(self, remote_id)
        project.sync()
        return project.id

    def register(self, project):
        self.request("POST", "projects", dict(project_id=project.id))
        self.request(
            "POST",
            f"projects/{project.id}/streams",
            dict(stream_id=project.stream, device=project.public),
        )

    def submit(self, bundle, *, project_id, previous=None, anonymous=True):
        from .review import Review

        raw = read(bundle.path)
        ensure(
            sha(canon(raw["manifest"])) == bundle.digest
            and project_id == raw["manifest"]["project"],
            "manifest changed",
        )
        Review(raw, trust=self.trust)
        index = self.request(
            "POST",
            "submissions",
            dict(
                project_id=project_id,
                digest=bundle.digest,
                previous=previous,
                anonymous=anonymous,
            ),
        )
        body = verify_sig(self.trust["verify"], index, "submission")
        ensure(
            body["digest"] == bundle.digest
            and body["project"] == project_id
            and body["previous"] == previous,
            "wrong index",
        )
        if raw.get("index") is not None:
            ensure(raw["index"] == index, "already submitted, export a new file")
        raw["index"] = index
        save(bundle.path, raw, replace=True)
        return Submission(body["id"], body["revision"], body["digest"], previous)

    def grant(self, submission, *, expires_at, role="reviewer"):
        return self.request(
            "POST",
            f"submissions/{submission}/grants",
            dict(expires_at=expires_at, role=role),
        )["token"]

    def revoke(self, grant_id):
        self.request("DELETE", "grants/" + grant_id.split(".")[0])

    def receipt(self, stream, seq):
        answer = self.request("GET", f"streams/{stream}/receipts/{seq}")
        h = verify_batch(answer, self.trust)
        ensure((stream, seq) == (h["stream"], h["seq"]), "wrong receipt")
        return answer

    def index(self, submission):
        return verify_sig(
            self.trust["verify"],
            self.request("GET", f"submissions/{submission}/index"),
            "submission",
        )

    def _archive(self, sid, data=None):
        import re

        ensure(
            self.token and re.fullmatch(r"sub_[0-9a-f]{24}", sid),
            "invalid session or submission",
        )
        response = requests.request(
            "GET" if data is None else "PUT",
            self.server + "/v1/submissions/" + sid + "/archive",
            data=data,
            headers={
                "Authorization": "Bearer " + self.token,
                "Content-Type": "application/octet-stream",
            },
            timeout=(3, 60),
            allow_redirects=False,
        )
        ensure(response.status_code == 200, f"archive HTTP {response.status_code}")
        return response

    def archive(self, submission, bundle, *, upload=False):
        from .review import Review
        from .core import parse, MAX
        from pathlib import Path

        ensure(upload, "explicit upload=True required")
        raw = Path(bundle).read_bytes()
        ensure(
            len(raw) < MAX
            and (Review(parse(raw), trust=self.trust).index or {}).get("id")
            == submission,
            "wrong submission",
        )
        result = self._archive(submission, raw).json()
        ensure(result["sha256"] == sha(raw), "archive mismatch")
        return result

    def download(self, submission, *, into):
        from .core import write, parse, MAX
        from .review import Review

        raw = self._archive(submission).content
        ensure(
            len(raw) < MAX
            and (Review(parse(raw), trust=self.trust).index or {}).get("id")
            == submission,
            "wrong submission",
        )
        return write(into, raw)

    def open_temp(self, path, receipt):
        from pathlib import Path
        from .core import verify_temp, verify_batch, b64, un64, parse

        cipher = Path(path).read_bytes()
        expected = verify_temp(cipher, receipt, self.trust)
        h = verify_batch(receipt, self.trust)
        result = self.request(
            "POST",
            f"streams/{h['stream']}/temp/{h['seq']}",
            dict(ciphertext=b64(cipher)),
        )
        raw = un64(result["content"])
        ensure(sha(raw) == expected, "wrong TEMP plaintext")
        return parse(raw)

    def logout(self):
        self.token = None


def login(server, *, profile="default", trust=None, token=None):
    prefix = (
        "TRACEPAPER_" if profile == "default" else "TRACEPAPER_" + profile.upper() + "_"
    )
    return Session(
        server,
        trust=trust or os.getenv(prefix + "TRUST"),
        token=token or os.getenv(prefix + "TOKEN"),
    )
