"""What the bot does, independent of Slack's SDK (tests drive it with a fake Slack client).

- sync(): every few seconds, and after each click. Posts each new pending approval once, and updates a
  posted message when its approval changed (approved and executed, denied, expired, failed). Where
  it posted is stored at the gateway, so a restarted bot neither posts twice nor forgets a message.
- approve / deny clicks: forwarded to the gateway as "this Slack user clicked this, on this
  review_hash". High risk first opens a modal where the user types the deployment name.
- The gateway's answer decides. A refusal (not on the allow-list, separation of duties, rate limit,
  already decided...) is shown to the clicker only (ephemeral); the channel message shows the outcome.

The bot never decides anything itself: it cannot approve without a click, and a click does nothing
the gateway does not allow.
"""

from __future__ import annotations

import json
import logging
import threading
from typing import Any, Protocol

from approvals_bot import render
from approvals_bot.relay import RelayClient

log = logging.getLogger("opsmesh.approvals_bot")


class Slack(Protocol):
    """The four Slack Web API calls the bot makes (slack_sdk.WebClient has them)."""

    def chat_postMessage(self, **kwargs: Any) -> Any: ...
    def chat_update(self, **kwargs: Any) -> Any: ...
    def chat_postEphemeral(self, **kwargs: Any) -> Any: ...
    def views_open(self, **kwargs: Any) -> Any: ...


class ApprovalsBot:
    def __init__(self, slack: Slack, gateway: RelayClient, channel: str, dashboard_url: str | None = None):
        self.slack = slack
        self.gateway = gateway
        self.channel = channel
        self.dashboard = dashboard_url
        self._lock = threading.Lock()
        self._trace_headers: dict[str, str] = {}

    # ----- keeping Slack in step with the gateway -----

    def sync(self) -> None:
        with self._lock:
            for a in self.gateway.approvals():
                try:
                    self._sync_one(a)
                except Exception:   # one bad message must not stop the others
                    log.exception("could not sync approval %s", a.get("id"))

    def _sync_one(self, a: dict[str, Any]) -> None:
        posted = a.get("slack")
        if posted is None:
            if a["status"] != "pending":
                return   # decided before it was ever posted (e.g. on the CLI): nothing to show
            r = self.slack.chat_postMessage(channel=self.channel, **render.message(a, self.dashboard))
            self.gateway.posted(a["id"], r["channel"], r["ts"], "pending")
            log.info("posted %s to %s", a["id"], r["channel"])
            return
        if posted.get("shown_status") != a["status"] and a["status"] != "executing":
            self.slack.chat_update(channel=posted["channel"], ts=posted["ts"], **render.message(a, self.dashboard))
            self.gateway.posted(a["id"], posted["channel"], posted["ts"], a["status"])
            log.info("updated %s: %s", a["id"], a["status"])

    def _find(self, approval_id: str) -> dict[str, Any] | None:
        return next((a for a in self.gateway.approvals() if a["id"] == approval_id), None)

    # ----- clicks -----

    def on_button(self, body: dict[str, Any]) -> None:
        """block_actions from the Approve or Deny button (already acknowledged to Slack)."""
        action = body["actions"][0]
        user = body["user"]["id"]
        channel = (body.get("channel") or {}).get("id")
        try:
            value = json.loads(action["value"])
            approval_id, review_hash = value["id"], value["review_hash"]
        except (ValueError, KeyError, TypeError):
            return self._tell(channel, user, "This button is damaged; nothing was sent.")
        a = self._find(approval_id)
        if a is None:
            return self._tell(channel, user, "This approval is gone (older than 24 hours).")
        posted = a.get("slack") or {}
        if (posted.get("channel"), posted.get("ts")) != (channel, (body.get("message") or {}).get("ts")):
            log.warning("ignored a click on %s that did not come from the message the bot posted", approval_id)
            return
        if a["status"] != "pending":
            return self._tell(channel, user, f"Already {a['status']}" + (
                f" by {a.get('decided_by_name') or a.get('decided_by')}" if a.get("decided_by") else "") + ".")
        if action["action_id"] == "deny":
            return self._decide(approval_id, "deny", body, review_hash, reason=f"denied in Slack by {self._name(body)}")
        if a.get("confirm_required"):
            self.slack.views_open(trigger_id=body["trigger_id"], view=render.confirm_modal(a, channel, posted["ts"]))
            return
        self._decide(approval_id, "approve", body, review_hash)

    @staticmethod
    def _typed(body: dict[str, Any]) -> tuple[dict[str, Any], str]:
        view = body["view"]
        return json.loads(view["private_metadata"]), view["state"]["values"]["typed"]["value"]["value"] or ""

    def on_modal_check(self, body: dict[str, Any]) -> dict[str, str] | None:
        """Before Slack closes the modal: a typo is shown in the modal itself. (Only for convenience:
        the gateway compares the typed name again and refuses on its own.)"""
        meta, typed = self._typed(body)
        a = self._find(meta["id"])
        if a is not None and typed.strip() != str(a.get("confirm_text")):
            return {"typed": f"Type exactly {a.get('confirm_text')} (the deployment), or cancel."}
        return None

    def on_modal(self, body: dict[str, Any]) -> None:
        """view_submission of the confirmation modal, after on_modal_check passed and Slack was answered."""
        meta, typed = self._typed(body)
        self._decide(meta["id"], "approve", body | {"channel": {"id": meta.get("channel")}}, meta["review_hash"],
                     confirm_text=typed)

    def _decide(self, approval_id: str, verb: str, body: dict[str, Any], review_hash: str,
                confirm_text: str | None = None, reason: str | None = None) -> None:
        user = body["user"]["id"]
        status, data = self.gateway.decide(approval_id, verb, user, self._name(body), review_hash, confirm_text, reason,
                                           headers=self._trace_headers)
        channel = (body.get("channel") or {}).get("id") or self.channel
        if status != 200:
            log.info("the gateway refused %s of %s by %s: %s", verb, approval_id, user, data.get("error"))
            self._tell(channel, user, f"The gateway refused: {data.get('error')}")
        self.sync()   # the channel message shows the outcome right away

    # ----- helpers -----

    def _tell(self, channel: str | None, user: str, text: str) -> None:
        self.slack.chat_postEphemeral(channel=channel or self.channel, user=user, text=render.esc(text)[:2900])

    @staticmethod
    def _name(body: dict[str, Any]) -> str | None:
        u = body.get("user") or {}
        return u.get("username") or u.get("name")
