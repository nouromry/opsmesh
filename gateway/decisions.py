"""The decision log: one JSON line per decision, allowed or not (format: docs/decision-log.md).

It is append-only, and it is also the gateway's memory: on start the gateway replays the last
24 hours to rebuild its budget and blast-radius counters and the kill switch, so restarting or
crashing the gateway does not reset them.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import sys
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO

SCHEMA_VERSION = 1
_SECRET_KEY = re.compile(r"token|secret|password|passwd|api[_-]?key|authorization|credential|cookie|private",
                         re.IGNORECASE)
_SECRET_VALUE = re.compile(r"\b(eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}|sk-[A-Za-z0-9_-]{16,}|AIza[\w-]{20,})")
log = logging.getLogger("opsmesh.decisions")


def fingerprint(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode()).hexdigest()[:12]


def redact(value: Any, key: str = "") -> Any:
    """Secrets are replaced by a short hash, so records can still be matched without exposing them."""
    if key and _SECRET_KEY.search(key):
        return fingerprint(json.dumps(value, sort_keys=True)) if value is not None else None
    if isinstance(value, dict):
        return {k: redact(v, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v) for v in value]
    if isinstance(value, str):
        return _SECRET_VALUE.sub(lambda m: fingerprint(m.group(0)), value[:2000])
    return value


def now_iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_time(value: str) -> float:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


class DecisionLog:
    def __init__(self, path: Path | None, stream: TextIO | None = sys.stdout):
        self.path = path
        self.stream = stream
        self._file: TextIO | None = None
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            self._file = path.open("a", encoding="utf-8", newline="\n")

    def write(self, record: dict[str, Any]) -> dict[str, Any]:
        record = {"v": SCHEMA_VERSION, **record}
        record["args"] = redact(record.get("args"))
        line = json.dumps(record, separators=(",", ":"), sort_keys=False, default=str)
        if self._file is not None:
            self._file.write(line + "\n")
            self._file.flush()
        if self.stream is not None:
            print(line, file=self.stream, flush=True)
        return record

    def replay(self, since: float) -> Iterator[dict[str, Any]]:
        """Records at or after `since` (epoch seconds), oldest first. Damaged lines are skipped."""
        if self.path is None or not self.path.exists():
            return
        with self.path.open(encoding="utf-8") as f:
            for line in f:
                try:
                    record = json.loads(line)
                    if parse_time(record["time"]) >= since:
                        yield record
                except (ValueError, KeyError, TypeError):
                    log.warning("skipped a damaged decision log line")

    def close(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None
