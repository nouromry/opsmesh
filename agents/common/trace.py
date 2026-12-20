"""Structured trace: one record per tool call or agent-to-agent call.

Each record is returned to the caller and also printed as one JSON line on stdout. The Phase 4
governance gateway will consume this format, so treat the field names as a contract.
"""

from __future__ import annotations

import logging
import sys
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel

log = logging.getLogger("opsmesh.trace")


class TraceRecord(BaseModel):
    ts: str
    incident_id: str
    agent: str
    seq: int
    kind: Literal["mcp_tool", "a2a_call"]
    name: str
    args: dict[str, Any]
    duration_ms: float
    ok: bool
    error: str | None = None  # short error code, never raw output


class Trace:
    def __init__(self, incident_id: str, agent: str):
        self.incident_id = incident_id
        self.agent = agent
        self.records: list[TraceRecord] = []

    def add(
        self, kind: Literal["mcp_tool", "a2a_call"], name: str, args: dict[str, Any], duration_s: float,
        error: str | None = None,
    ) -> TraceRecord:
        rec = TraceRecord(
            ts=datetime.now(UTC).isoformat(timespec="milliseconds"),
            incident_id=self.incident_id,
            agent=self.agent,
            seq=len(self.records) + 1,
            kind=kind,
            name=name,
            args=args,
            duration_ms=round(duration_s * 1000, 1),
            ok=error is None,
            error=error,
        )
        self.records.append(rec)
        log.info(rec.model_dump_json())
        return rec


def configure_logging() -> None:
    """Trace lines go to stdout as bare JSON; everything else goes to stderr."""
    logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="%(levelname)s %(name)s: %(message)s")
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("%(message)s"))
    log.handlers = [handler]
    log.propagate = False
