"""Opt-in recording wrapper, for use inside a tracked child process."""

import os
import re
from pathlib import Path
from urllib.parse import urlsplit

from .core import now, save, uid


def redact(value):
    if isinstance(value, dict):
        return {
            k: "[removed]"
            if re.search("secret|token|password|key|authorization|cookie", k, re.I)
            else redact(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return list(map(redact, value))
    if isinstance(value, str):
        return re.sub(r"(?i)(bearer\s+|sk-)[\w.\-]+", "[removed]", value)
    return value


def capture_call(func, *, endpoint, model, request):
    """Call func(**request); use dict/list or an SDK model with model_dump()."""
    path = os.getenv("TRACEPAPER_CALLS")
    mode = os.getenv("TRACEPAPER_CAPTURE", "off")
    if not path or mode == "off":
        return func(**request)
    url = urlsplit(endpoint)
    e = dict(service=url.hostname, model=model, started=now(), mode=mode, success=False)
    try:
        if mode in {"restricted", "redacted"}:
            e["request"] = redact(request)
        result = func(**request)
        e["success"] = True
        if mode in {"restricted", "redacted"}:
            e["response"] = redact(
                result.model_dump(mode="json")
                if hasattr(result, "model_dump")
                else result
            )
        return result
    finally:
        e["ended"] = now()
        try:
            save(Path(path) / (uid("call") + ".json"), e)
        except (ValueError, TypeError, OSError):
            save(
                Path(path) / (uid("gap") + ".json"),
                dict(mode=mode, gap="unsupported payload"),
            )
