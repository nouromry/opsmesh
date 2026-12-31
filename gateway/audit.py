"""Tamper evidence for the decision log (format v2, docs/decision-log.md).

Hash chain. Every line carries seq (1, 2, 3, ...), prev_hash (the hash of the line before; the
first line uses GENESIS) and

    hash = "sha256:" + SHA-256( canonical JSON of the line without "hash"  +  prev_hash )

where canonical JSON is sorted keys, no spaces, UTF-8. Changing, removing, inserting or reordering
a line breaks the chain at that point.

Signed checkpoints. A chain alone can be recomputed by whoever rewrites the whole file. So every
N lines, when the gateway starts and when it stops, it signs {seq, hash, time} with its audit key
(ES256, .keys/gateway/audit.pem, made by scripts/keys.py, used for nothing else). Checkpoints go to
audit-checkpoints.jsonl next to the log, and to Loki with every decision line. Without the key
nobody can produce a checkpoint for a rewritten file, and a log cut back below a checkpoint is
caught by that checkpoint, or by the copy in Loki if the checkpoint file was cut back too.

What it does not prevent: the lines after the last checkpoint can be rewritten consistently by
someone who holds the volume, until the next checkpoint; Loki has a copy of those lines too.
"""

from __future__ import annotations

import hashlib
import json
import logging
import queue
import threading
import time
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from typing import Any

import httpx
import jwt

FORMAT = 2
GENESIS = "sha256:" + "0" * 64
ISSUER = "opsmesh-gateway-audit"
CHECKPOINT_TYPE = "opsmesh-audit-checkpoint+jwt"
LOKI_LABELS = {"job": "opsmesh-gateway"}   # no "service" label: logs-mcp (the agents) only reads {service=...}
log = logging.getLogger("opsmesh.audit")


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def line_hash(record: dict[str, Any], prev_hash: str) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    return "sha256:" + hashlib.sha256(canonical(body) + prev_hash.encode("ascii")).hexdigest()


class AuditSigner:
    def __init__(self, private_pem: bytes):
        self.private_pem = private_pem

    def checkpoint(self, seq: int, hash_: str, time_iso: str) -> dict[str, Any]:
        claims = {"iss": ISSUER, "seq": seq, "hash": hash_, "time": time_iso}
        sig = jwt.encode(claims, self.private_pem, algorithm="ES256", headers={"typ": CHECKPOINT_TYPE, "kid": "audit"})
        return {"type": "audit_checkpoint", "seq": seq, "hash": hash_, "time": time_iso, "sig": sig}


def checkpoint_error(cp: Any, public_pem: bytes) -> str | None:
    """None if the checkpoint is signed by the audit key and says what its fields say."""
    if not isinstance(cp, dict) or not isinstance(cp.get("sig"), str):
        return "not a checkpoint"
    try:
        if jwt.get_unverified_header(cp["sig"]).get("typ") != CHECKPOINT_TYPE:
            return "wrong token type"
        claims = jwt.decode(cp["sig"], public_pem, algorithms=["ES256"], issuer=ISSUER,
                            options={"require": ["iss", "seq", "hash", "time"]})
    except jwt.PyJWTError as e:
        return f"bad signature ({type(e).__name__})"
    if (claims["seq"], claims["hash"], claims["time"]) != (cp.get("seq"), cp.get("hash"), cp.get("time")):
        return "the fields do not match what was signed"
    return None


# ---------- verification (scripts/verify_audit.py, the gateway on start, the dashboard) ----------

@dataclass
class Problem:
    line: int | None   # 1-based line number in the log, None for a problem with a checkpoint
    seq: int | None
    kind: str          # damaged | edited | missing | reordered | unchained | truncated | checkpoint | loki | unsigned
    detail: str


@dataclass
class Report:
    lines: int = 0
    legacy_lines: int = 0          # format v1 lines before the chain starts (not protected)
    last_seq: int = 0
    last_hash: str = GENESIS
    checkpoints: int = 0
    verified_seq: int = 0          # the highest seq covered by a valid, matching checkpoint
    last_checkpoint: dict[str, Any] | None = None
    loki_checked: bool = False
    problems: list[Problem] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems and (self.checkpoints > 0 or self.last_seq == 0)

    @property
    def unsigned_tail(self) -> int:
        return max(0, self.last_seq - self.verified_seq)

    @property
    def first_problem(self) -> Problem | None:
        return self.problems[0] if self.problems else None

    def summary(self) -> dict[str, Any]:
        out = {k: v for k, v in asdict(self).items() if k != "problems"}
        return out | {"ok": self.ok, "unsigned_tail": self.unsigned_tail,
                      "first_problem": asdict(self.first_problem) if self.first_problem else None,
                      "problems": [asdict(p) for p in self.problems[:20]]}


def _parse(lines: Iterable[str]) -> list[tuple[int, dict[str, Any] | None, str]]:
    out = []
    for n, raw in enumerate(lines, 1):
        text = raw.rstrip("\r\n")
        if not text:
            out.append((n, None, "an empty line"))
            continue
        try:
            value = json.loads(text)
            out.append((n, value, "") if isinstance(value, dict) else (n, None, "not a JSON object"))
        except ValueError:
            out.append((n, None, "not valid JSON"))
    return out


def verify(log_lines: Iterable[str], checkpoint_lines: Iterable[str], public_pem: bytes,
           loki: dict[str, Any] | None = None) -> Report:
    """Checks the chain, then every checkpoint against it, then (optionally) the copies in Loki.

    loki: {"checkpoints": [...], "hashes": {seq: hash}} from LokiReader.fetch()."""
    report = Report()
    parsed = _parse(log_lines)
    if parsed and parsed[-1][1] is None and parsed[-1][2] == "an empty line":
        parsed.pop()   # a trailing newline
    report.lines = len(parsed)
    seq_at: dict[int, int] = {}   # seq -> line number, for "reordered"
    for n, rec, _ in parsed:
        if rec is not None and isinstance(rec.get("seq"), int):
            seq_at.setdefault(rec["seq"], n)
    hashes: dict[int, str] = {}
    prev_seq, prev_hash, started = 0, GENESIS, False

    def problem(line, seq, kind, detail):
        report.problems.append(Problem(line, seq, kind, detail))

    for n, rec, error in parsed:
        if rec is None:
            problem(n, None, "damaged", f"line {n} is {error}")
            continue
        if "hash" not in rec:
            if not started and rec.get("v") == 1:
                report.legacy_lines += 1   # written before the chain existed
                continue
            problem(n, rec.get("seq"), "unchained", f"line {n} has no hash inside the chain")
            continue
        started = True
        seq = rec.get("seq")
        if not isinstance(seq, int):
            problem(n, None, "damaged", f"line {n} has no seq")
            continue
        expected = prev_seq + 1
        if seq != expected:
            if seq > expected and expected not in seq_at:
                problem(n, seq, "missing", f"line {n}: seq {expected}..{seq - 1} missing (removed lines)")
            else:
                where = f" (seq {expected} is at line {seq_at[expected]})" if expected in seq_at else ""
                problem(n, seq, "reordered", f"line {n}: seq {seq} where {expected} was expected{where}")
        elif rec.get("prev_hash") != prev_hash:
            problem(n, seq, "edited", f"line {n} (seq {seq}): prev_hash does not match the line before")
        if line_hash(rec, rec.get("prev_hash", "")) != rec["hash"]:
            problem(n, seq, "edited", f"line {n} (seq {seq}): its content does not match its hash (changed)")
        hashes[seq] = rec["hash"]
        prev_seq, prev_hash = seq, rec["hash"]   # resynchronise, so one change is reported once
    report.last_seq, report.last_hash = prev_seq, prev_hash

    checkpoints = [c for _, c, _ in _parse(checkpoint_lines) if c is not None]
    report.checkpoints = len(checkpoints)
    if report.last_seq and not checkpoints:
        problem(None, None, "unsigned", "no signed checkpoint: nothing proves the log was not rewritten")
    for cp in checkpoints:
        _check_checkpoint(report, cp, hashes, public_pem, "checkpoint")
    if loki is not None:
        report.loki_checked = True
        local = {(c.get("seq"), c.get("hash")) for c in checkpoints}
        for cp in loki.get("checkpoints", []):
            if _check_checkpoint(report, cp, hashes, public_pem, "loki") and (cp.get("seq"), cp.get("hash")) not in local:
                problem(None, cp.get("seq"), "loki", f"Loki has a signed checkpoint at seq {cp.get('seq')} that "
                        "audit-checkpoints.jsonl does not: checkpoints were removed")
        for seq, h in sorted(loki.get("hashes", {}).items()):
            if seq in hashes and hashes[seq] != h:
                problem(seq_at.get(seq), seq, "loki", f"seq {seq} differs from the copy in Loki")
            elif seq > report.last_seq:
                problem(None, seq, "loki", f"Loki has lines up to seq {max(loki['hashes'])}, but the log ends at "
                        f"seq {report.last_seq}: it was cut back")
                break
    report.problems.sort(key=lambda p: (p.line is None, p.line or 0, p.seq or 0))
    return report


def _check_checkpoint(report: Report, cp: dict[str, Any], hashes: dict[int, str], public_pem: bytes,
                      kind: str) -> bool:
    err = checkpoint_error(cp, public_pem)
    if err:
        report.problems.append(Problem(None, cp.get("seq"), kind, f"checkpoint at seq {cp.get('seq')}: {err}"))
        return False
    seq = cp["seq"]
    if seq > report.last_seq:
        report.problems.append(Problem(None, seq, "truncated", f"a signed checkpoint covers seq {seq}, but the log "
                                       f"ends at seq {report.last_seq}: lines were cut from the end"))
        return True
    if seq > 0 and hashes.get(seq) != cp["hash"]:
        report.problems.append(Problem(None, seq, "edited", f"seq {seq} does not match its signed checkpoint "
                                       "(the log was rewritten)"))
        return True
    if seq >= report.verified_seq:
        report.verified_seq, report.last_checkpoint = seq, cp
    return True


# ---------- Loki: an independent copy of every line and checkpoint ----------

class LokiShipper:
    """Pushes decision lines and checkpoints to Loki from a background thread. Best effort: the
    gateway never waits for Loki, and a full queue drops lines (the file is the record)."""

    def __init__(self, url: str, flush_s: float = 1.0, transport: httpx.BaseTransport | None = None):
        self.push_url = url.rstrip("/") + "/loki/api/v1/push"
        self.transport = transport
        self.q: queue.Queue[tuple[str, str, str]] = queue.Queue(maxsize=10_000)
        self.flush_s = flush_s
        self.dropped = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="loki-shipper", daemon=True)
        self._thread.start()

    def push(self, stream: str, line: str) -> None:
        try:
            self.q.put_nowait((stream, str(time.time_ns()), line))
        except queue.Full:
            self.dropped += 1

    def close(self, timeout_s: float = 3.0) -> None:
        self._stop.set()
        self._thread.join(timeout_s)

    def _run(self) -> None:
        with httpx.Client(timeout=5, transport=self.transport) as http:
            while not (self._stop.is_set() and self.q.empty()):
                batch: dict[str, list[list[str]]] = {}
                try:
                    stream, ts, line = self.q.get(timeout=self.flush_s)
                    batch.setdefault(stream, []).append([ts, line])
                    while len(batch.get(stream, [])) < 500:
                        stream, ts, line = self.q.get_nowait()
                        batch.setdefault(stream, []).append([ts, line])
                except queue.Empty:
                    pass
                if not batch:
                    continue
                body = {"streams": [{"stream": LOKI_LABELS | {"stream": s}, "values": v} for s, v in batch.items()]}
                try:
                    http.post(self.push_url, json=body).raise_for_status()
                except httpx.HTTPError as e:
                    self.dropped += sum(len(v) for v in batch.values())
                    log.warning("could not push %d audit lines to Loki (%s)", sum(len(v) for v in batch.values()),
                                type(e).__name__)


def fetch_from_loki(url: str, since_s: float, until_s: float | None = None,
                    http: httpx.Client | None = None) -> dict[str, Any]:
    """The checkpoints and line hashes the gateway shipped to Loki, oldest first."""
    own = http is None
    http = http or httpx.Client(timeout=30)
    out: dict[str, Any] = {"checkpoints": [], "hashes": {}}
    try:
        for stream in ("audit", "decisions"):
            start_ns = int(since_s * 1e9)
            end_ns = int((until_s or time.time() + 60) * 1e9)
            while True:
                r = http.get(url.rstrip("/") + "/loki/api/v1/query_range", params={
                    "query": f'{{job="{LOKI_LABELS["job"]}",stream="{stream}"}}', "start": str(start_ns),
                    "end": str(end_ns), "limit": "5000", "direction": "forward"})
                r.raise_for_status()
                values = sorted((int(ts), line) for s in r.json()["data"]["result"] for ts, line in s["values"])
                for _, line in values:
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    if stream == "audit":
                        out["checkpoints"].append(rec)
                    elif isinstance(rec.get("seq"), int) and isinstance(rec.get("hash"), str):
                        out["hashes"][rec["seq"]] = rec["hash"]
                if len(values) < 5000:
                    break
                start_ns = values[-1][0] + 1
    finally:
        if own:
            http.close()
    return out
