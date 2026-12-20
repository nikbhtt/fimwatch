"""Baselines are JSON files signed with HMAC-SHA256, so a tampered baseline is refused rather than trusted."""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .scan import FileRecord

FORMAT = 1


class BaselineError(RuntimeError):
    pass


@dataclass
class Baseline:
    root: str
    created: str
    ignore: list[str]
    records: dict[str, FileRecord]


def _payload(b: Baseline) -> bytes:
    body = {"format": FORMAT, "root": b.root, "created": b.created, "ignore": b.ignore,
            "records": [r.to_dict() for r in b.records.values()]}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def _sign(payload: bytes, key: bytes) -> str:
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def save_baseline(path: str | Path, root: str, records: dict[str, FileRecord], key: bytes,
                  ignore: list[str] | None = None, created: str | None = None) -> Baseline:
    if not key:
        raise BaselineError("a signing key is required (set FIMWATCH_KEY)")
    b = Baseline(str(root), created or datetime.now(timezone.utc).isoformat(timespec="seconds"),
                 list(ignore or []), records)
    payload = _payload(b)
    doc = {"signature": _sign(payload, key), "baseline": json.loads(payload)}
    Path(path).write_text(json.dumps(doc, indent=1, sort_keys=True))
    return b


def load_baseline(path: str | Path, key: bytes) -> Baseline:
    try:
        doc = json.loads(Path(path).read_text())
        body = doc["baseline"]
        sig = doc["signature"]
    except (OSError, ValueError, KeyError) as exc:
        raise BaselineError(f"cannot read baseline: {exc}") from exc
    if body.get("format") != FORMAT:
        raise BaselineError(f"unsupported baseline format {body.get('format')}")
    payload = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    if not key or not hmac.compare_digest(_sign(payload, key), sig):
        raise BaselineError("baseline signature does not match: it was modified or the key is wrong")
    records = {r["path"]: FileRecord(**r) for r in body["records"]}
    return Baseline(body["root"], body["created"], body["ignore"], records)
