"""Budgets, blast-radius counters and the kill switch: kept in SQLite, and rebuilt from the decision log.

`observe()` is the only way counters change, and it reads nothing but decision log records. The
live gateway feeds it each record it writes, and writes the new value to SQLite (gateway/store.py).
A restarted gateway loads SQLite and also replays the last 24 hours of the log (Gateway.__init__):
if the two disagree it raises an alert and keeps the higher value of each counter, so a crash or a
damaged file never loosens a limit.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import TYPE_CHECKING, Any

from gateway.decisions import parse_time

if TYPE_CHECKING:
    from gateway.store import Store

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
    def __init__(self, store: Store | None = None) -> None:
        self.tool_calls: Counter[tuple[str, str]] = Counter()  # (incident, agent)
        self.a2a_messages: Counter[str] = Counter()  # incident
        self.applied_writes: Counter[str] = Counter()  # incident
        self.last_write: dict[str, float] = {}  # "namespace/deployment" -> time
        self.store = store  # set after the startup cross-check; from then on every change is written

    def observe(self, record: dict[str, Any], kill: KillSwitch | None = None) -> None:
        incident = record.get("incident_id") or "-"
        event, method = record.get("event"), record.get("method")
        if event == "mcp" and method == "tools/call" and (record.get("forwarded") or record.get("decision") == "require_approval"):
            key = (incident, record.get("agent") or "-")
            self.tool_calls[key] += 1
            self._save("tool_calls", "\n".join(key), self.tool_calls[key], record)
        if event == "a2a" and method == "SendMessage" and record.get("forwarded"):
            self.a2a_messages[incident] += 1
            self._save("a2a_messages", incident, self.a2a_messages[incident], record)
        if target := record.get("applied_write"):
            self.applied_writes[incident] += 1
            self.last_write[target] = parse_time(record["time"])
            self._save("applied_writes", incident, self.applied_writes[incident], record)
            self._save("last_write", target, self.last_write[target], record)
        if event == "kill_switch" and kill is not None and record.get("decision") == "allow":
            kill.api_mode = record.get("kill_switch", kill.api_mode)

    def _save(self, kind: str, key: str, value: float, record: dict[str, Any]) -> None:
        if self.store is not None:
            self.store.put_counter(kind, key, value, parse_time(record["time"]))

    def values(self) -> dict[tuple[str, str], float]:
        out: dict[tuple[str, str], float] = {}
        out |= {("tool_calls", "\n".join(k)): v for k, v in self.tool_calls.items() if v}
        out |= {("a2a_messages", k): v for k, v in self.a2a_messages.items() if v}
        out |= {("applied_writes", k): v for k, v in self.applied_writes.items() if v}
        out |= {("last_write", k): v for k, v in self.last_write.items()}
        return out

    def set(self, kind: str, key: str, value: float) -> None:
        if kind == "tool_calls":
            incident, _, agent = key.partition("\n")
            self.tool_calls[(incident, agent)] = int(value)
        elif kind == "a2a_messages":
            self.a2a_messages[key] = int(value)
        elif kind == "applied_writes":
            self.applied_writes[key] = int(value)
        elif kind == "last_write":
            self.last_write[key] = float(value)

    def reconcile(self, stored: list[tuple[str, str, float]]) -> list[dict[str, Any]]:
        """Compares the stored counters with these (rebuilt from the log) and keeps the higher of each.

        Returns the differences. For last_write, higher means more recent: the stricter cooldown."""
        mine = self.values()
        theirs = {(kind, key): value for kind, key, value in stored}
        diffs = []
        for kind, key in sorted(set(mine) | set(theirs)):
            a, b = mine.get((kind, key), 0), theirs.get((kind, key), 0)
            if abs(a - b) > (0.01 if kind == "last_write" else 0):
                diffs.append({"counter": kind, "key": key.replace("\n", "/"), "log": a, "sqlite": b})
                self.set(kind, key, max(a, b))
        return diffs

    def snapshot(self, incident: str | None, agent: str, deployment: str | None, now: float) -> dict[str, Any]:
        incident = incident or "-"
        last = self.last_write.get(deployment) if deployment else None
        return {
            "tool_calls": self.tool_calls[(incident, agent)],
            "a2a_messages": self.a2a_messages[incident],
            "applied_writes_incident": self.applied_writes[incident],
            "seconds_since_deployment_write": None if last is None else round(now - last, 1),
        }
