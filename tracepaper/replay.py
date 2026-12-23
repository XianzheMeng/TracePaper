"""Optional replay with an independently chosen, cached Docker image."""

import os
import re
import subprocess
import tempfile
from pathlib import Path

from .core import Run, ensure, parse, safe, uid, write


def replay_run(review, record, image):
    ensure(
        re.fullmatch(r"[a-z0-9][a-z0-9:/._-]*@sha256:[a-f0-9]{64}", image),
        "pin a trusted Docker image digest",
    )
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        files = parse(review.raw(record["snapshot"]))
        files.update(record["inputs"])
        for out in record["expected"]:
            files.pop(out, None)
        for name, i in files.items():
            write(root / safe(name), review.raw(i))
        ensure("," not in tmp, "unsupported temp location")
        name = uid("replay")
        ensure(isinstance(record["command"], list) and record["command"], "bad command")
        cmd = [
            "docker",
            "run",
            "--name",
            name,
            "--rm",
            "--pull=never",
            "--network=none",
            "--read-only",
            "--pids-limit=100",
            "--memory=1g",
            "--cpus=1",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--user=65534:65534",
            "--workdir=/work",
            "--mount",
            "type=bind,source=" + tmp + ",target=/inputs,readonly",
            "--tmpfs",
            "/work:size=128m,mode=1777",
            "--tmpfs",
            "/tmp:size=128m,mode=1777",
            "--entrypoint=/bin/sh",
            image,
            "-c",
            'cp -R /inputs/. /work/ && exec "$@"',
            "run",
            *record["command"],
        ]
        # Read-only source mount. Do not allow untrusted output paths back on host.
        if os.name != "nt":
            root.chmod(0o755)
            for node in root.rglob("*"):
                node.chmod(0o755 if node.is_dir() else 0o444)
        try:
            code = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=120,
            ).returncode
        except subprocess.TimeoutExpired:
            subprocess.run(
                ["docker", "rm", "-f", name], timeout=10, capture_output=True
            )
            raise
        return Run(
            name,
            "succeeded" if code == 0 else "failed",
            record["snapshot"],
            code,
            ("exit status only; no independent score evidence",),
        )
