"""Budgets, blast-radius counters and the kill switch, rebuilt from the decision log on start.

`observe()` is the only way counters change, and it reads nothing but decision log records. The
live gateway feeds it each record it writes; a restarted gateway feeds it the last 24 hours of the
log. Both therefore end up with the same numbers, and a crash resets nothing.
"""

from __future__ import annotations

import logging
from collections import Counter
from pathlib import Path
from typing import Any

from gateway.decisions import DecisionLog, parse_time

log = logging.getLogger("opsmesh.gateway")

KILL_MODES = ("off", "read-only", "stop")  # least to most restrictive
REPLAY_WINDOW_S = 24 * 3600


def stricter(a: str, b: str) -> str:
    return max(a, b, key=KILL_MODES.index)


class KillSwitch:
    """Two sources, and the stricter wins: the API (logged, so it survives restarts) and an
    optional file (a ConfigMap key on Kubernetes, for when the API is not reachable)."""

    def __init__(self, file: Path | None = None):
        self.api_mode = "off"
        self.file = file
        self._file_mode = "off"
        self._file_stamp: float | None = None

    def mode(self) -> str:
        return stricter(self.api_mode, self.file_mode())

    def file_mode(self) -> str:
        if self.file is None:
            return "off"
        try:
            stamp = self.file.stat().st_mtime
            if stamp != self._file_stamp:
                text = self.file.read_text(encoding="utf-8").strip().lower() or "off"
                self._file_mode = text if text in KILL_MODES else "stop"  # unreadable intent: be safe
                self._file_stamp = stamp
        except FileNotFoundError:
            self._file_mode, self._file_stamp = "off", None
        except OSError:
            self._file_mode = "stop"
        return self._file_mode


class Counters:
    def __init__(self) -> None:
        self.tool_calls: Counter[tuple[str, str]] = Counter()  # (incident, agent)
        self.a2a_messages: Counter[str] = Counter()  # incident
        self.applied_writes: Counter[str] = Counter()  # incident
        self.last_write: dict[str, float] = {}  # "namespace/deployment" -> time

    def observe(self, record: dict[str, Any], kill: KillSwitch | None = None) -> None:
        incident = record.get("incident_id") or "-"
        event, method = record.get("event"), record.get("method")
        if event == "mcp" and method == "tools/call" and (record.get("forwarded") or record.get("decision") == "require_approval"):
            self.tool_calls[(incident, record.get("agent") or "-")] += 1
        if event == "a2a" and method == "SendMessage" and record.get("forwarded"):
            self.a2a_messages[incident] += 1
        if target := record.get("applied_write"):
            self.applied_writes[incident] += 1
            self.last_write[target] = parse_time(record["time"])
        if event == "kill_switch" and kill is not None and record.get("decision") == "allow":
            kill.api_mode = record.get("kill_switch", kill.api_mode)

    def snapshot(self, incident: str | None, agent: str, deployment: str | None, now: float) -> dict[str, Any]:
        incident = incident or "-"
        last = self.last_write.get(deployment) if deployment else None
        return {
            "tool_calls": self.tool_calls[(incident, agent)],
            "a2a_messages": self.a2a_messages[incident],
            "applied_writes_incident": self.applied_writes[incident],
            "seconds_since_deployment_write": None if last is None else round(now - last, 1),
        }

    def replay(self, decisions: DecisionLog, now: float, kill: KillSwitch | None = None) -> int:
        n = 0
        for record in decisions.replay(now - REPLAY_WINDOW_S):
            self.observe(record, kill)
            n += 1
        log.info("rebuilt counters from %d decision log records", n)
        return n
