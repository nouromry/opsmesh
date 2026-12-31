"""Who may approve from Slack: the gateway's own allow-list, never the bot's.

    {"slack": {"U0123ABCD": {"name": "Nour", "human": "operator", "max_risk": "high"}}}

- the key is the Slack member ID (Slack profile -> "Copy member ID");
- name: shown in the decision log as approved_by_name (the display name sent by the relay is
  recorded too, but only this one is trusted);
- human: the CLI identity of the same person (.keys/humans/<human>.pem), so separation of duties
  can tell that the Slack user who approves is the human who started the incident;
- max_risk: the highest risk this person may approve (low, medium or high).

The file is a ConfigMap on Kubernetes (k8s/opsmesh/gateway.yaml) and config/approvers.json in
docker compose, mounted into the gateway only. It is read again when it changes. Missing or broken:
nobody is on the list, so every relayed decision is refused.
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any

SLACK_USER = re.compile(r"[UW][A-Z0-9]{2,20}")
RISKS = ("low", "medium", "high")
log = logging.getLogger("opsmesh.gateway")


class Approvers:
    def __init__(self, path: Path | None):
        self.path = path
        self._stamp: float | None = None
        self._slack: dict[str, dict[str, Any]] = {}

    def slack(self, user_id: str) -> dict[str, Any] | None:
        self._reload()
        return self._slack.get(user_id)

    def _reload(self) -> None:
        if self.path is None:
            return
        try:
            stamp = self.path.stat().st_mtime
        except OSError:
            self._slack, self._stamp = {}, None
            return
        if stamp == self._stamp:
            return
        self._stamp = stamp
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            self._slack = {uid: entry for uid, entry in (raw.get("slack") or {}).items() if _valid(uid, entry)}
        except (OSError, ValueError, AttributeError):
            log.error("the approver allow-list %s is unreadable: nobody may approve from Slack", self.path)
            self._slack = {}


def _valid(uid: Any, entry: Any) -> bool:
    ok = (isinstance(uid, str) and SLACK_USER.fullmatch(uid) is not None and isinstance(entry, dict)
          and isinstance(entry.get("name"), str) and entry.get("max_risk") in RISKS
          and (entry.get("human") is None or isinstance(entry.get("human"), str)))
    if not ok:
        log.error("ignored an invalid approver allow-list entry for %r", uid)
    return ok
