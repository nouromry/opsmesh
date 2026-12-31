"""The decision log: one JSON line per decision, allowed or not (format: docs/decision-log.md).

It is append-only and hash-chained, with signed checkpoints (gateway/audit.py), and it is also the
gateway's memory: on start the gateway replays the last 24 hours to rebuild its budget and
blast-radius counters and the kill switch, and compares them with SQLite (gateway/store.py).
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import os
import sys
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO

from gateway.audit import FORMAT, GENESIS, AuditSigner, LokiShipper, line_hash

SCHEMA_VERSION = FORMAT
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
    def __init__(self, path: Path | None, stream: TextIO | None = sys.stdout, signer: AuditSigner | None = None,
                 checkpoint_every: int = 100, shipper: LokiShipper | None = None, clock: Callable[[], float] = time.time):
        self.path = path
        self.stream = stream
        self.signer = signer
        self.checkpoint_every = max(1, checkpoint_every)
        self.shipper = shipper
        self.clock = clock
        self.on_checkpoint: Callable[[dict[str, Any]], None] | None = None
        self.checkpoints_path = path.parent / "audit-checkpoints.jsonl" if path is not None else None
        self._file: TextIO | None = None
        self.seq, self.head = 0, GENESIS
        self.checkpointed_seq = 0
        self._since_checkpoint = 0
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            self.seq, self.head = self._tail()
            self.checkpointed_seq = self._last_checkpoint_seq()
            self._file = path.open("a", encoding="utf-8", newline="\n")

    def _tail(self) -> tuple[int, str]:
        """The last chained line: the next one continues from it."""
        seq, head = 0, GENESIS
        if self.path is not None and self.path.exists():
            with self.path.open(encoding="utf-8") as f:
                for line in f:
                    try:
                        rec = json.loads(line)
                        if isinstance(rec.get("seq"), int) and isinstance(rec.get("hash"), str):
                            seq, head = rec["seq"], rec["hash"]
                    except (ValueError, AttributeError):
                        continue
        return seq, head

    def _last_checkpoint_seq(self) -> int:
        last = 0
        if self.checkpoints_path is not None and self.checkpoints_path.exists():
            for line in self.checkpoints_path.read_text(encoding="utf-8").splitlines():
                try:
                    last = max(last, int(json.loads(line)["seq"]))
                except (ValueError, KeyError, TypeError):
                    continue
        return last

    def write(self, record: dict[str, Any]) -> dict[str, Any]:
        record = {"v": SCHEMA_VERSION, "seq": self.seq + 1, **record}
        record["args"] = redact(record.get("args"))
        record = json.loads(json.dumps(record, default=str))   # exactly what is stored, so the hash matches it
        record["prev_hash"] = self.head
        record["hash"] = line_hash(record, self.head)
        line = json.dumps(record, separators=(",", ":"), sort_keys=False)
        if self._file is not None:
            self._file.write(line + "\n")
            self._file.flush()
        if self.stream is not None:
            print(line, file=self.stream, flush=True)
        if self.shipper is not None:
            self.shipper.push("decisions", line)
        self.seq, self.head = record["seq"], record["hash"]
        self._since_checkpoint += 1
        if self._since_checkpoint >= self.checkpoint_every:
            self.checkpoint()
        return record

    def checkpoint(self) -> dict[str, Any] | None:
        """Signs the current head (seq, hash, time). Nothing new since the last one: no checkpoint."""
        if self.signer is None or self.seq == 0 or self.seq == self.checkpointed_seq:
            return None
        cp = self.signer.checkpoint(self.seq, self.head, now_iso(self.clock()))
        line = json.dumps(cp, separators=(",", ":"))
        if self.checkpoints_path is not None:
            with self.checkpoints_path.open("a", encoding="utf-8", newline="\n") as f:
                f.write(line + "\n")
                f.flush()
                os.fsync(f.fileno())
        if self.stream is not None:
            print(line, file=self.stream, flush=True)
        if self.shipper is not None:
            self.shipper.push("audit", line)
        self.checkpointed_seq, self._since_checkpoint = self.seq, 0
        if self.on_checkpoint is not None:
            self.on_checkpoint(cp)
        return cp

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
        """On shutdown: one last checkpoint, so the tail is signed too."""
        if self._file is not None:
            self.checkpoint()
            self._file.close()
            self._file = None
        if self.shipper is not None:
            self.shipper.close()
            self.shipper = None
