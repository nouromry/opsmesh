"""Slack Block Kit for an approval: the pending message with its buttons, its final state, and the
modal where a high-risk change is confirmed by typing the deployment name.

Everything shown comes from the gateway's relay view. Text from it (reasons, diff values) is
escaped, so it cannot become a mention (<!channel>) or a link.
"""

from __future__ import annotations

import json
from typing import Any

MAX_DIFF_LINES = 8
MAX_TEXT = 2800   # Slack allows 3000 per text object


def esc(value: Any) -> str:
    return str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _clip(text: str, limit: int = MAX_TEXT) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def diff_text(diff: list[dict[str, Any]], link: str | None) -> str:
    lines = [f"`{esc(d.get('field'))}`: {esc(d.get('before'))} → *{esc(d.get('after'))}*" for d in diff[:MAX_DIFF_LINES]]
    if len(diff) > MAX_DIFF_LINES:
        lines.append(f"… and {len(diff) - MAX_DIFF_LINES} more")
    text = "\n".join(lines) or "_no change listed_"
    if link:
        text += f"\n<{link}|Full diff in the dashboard>"
    return _clip(text)


def dashboard_link(base: str | None, approval: dict[str, Any]) -> str | None:
    return f"{base.rstrip('/')}/approvals/?id={approval['id']}" if base else None


def header_fields(a: dict[str, Any]) -> list[dict[str, str]]:
    return [
        {"type": "mrkdwn", "text": f"*Incident*\n{esc(a.get('incident_id'))}"},
        {"type": "mrkdwn", "text": f"*Requested by*\n{esc(a.get('requested_by'))}"},
        {"type": "mrkdwn", "text": f"*Change*\n`{esc(a.get('tool'))}` on `{esc(a.get('target'))}`"},
        {"type": "mrkdwn", "text": f"*Risk*\n{esc(a.get('risk')).upper()}"},
    ]


def message(a: dict[str, Any], dashboard: str | None = None) -> dict[str, Any]:
    """chat.postMessage / chat.update arguments for this approval in its current state."""
    status = a["status"]
    blocks: list[dict[str, Any]] = [
        {"type": "header", "text": {"type": "plain_text", "text": f"Approval {status}: {a['tool']} {a['target']}"[:150]}},
        {"type": "section", "fields": header_fields(a)},
        {"type": "section", "text": {"type": "mrkdwn", "text": _clip(
            "*Why a human must decide*\n" + "\n".join(f"• {esc(r)}" for r in a.get("reasons", [])))}},
        {"type": "section", "text": {"type": "mrkdwn",
                                     "text": "*Dry-run diff*\n" + diff_text(a.get("diff", []), dashboard_link(dashboard, a))}},
    ]
    if status == "pending":
        note = (f"Expires {esc(a['expires_at'])}. High risk: you will be asked to type `{esc(a.get('confirm_text'))}`."
                if a.get("confirm_required") else f"Expires {esc(a['expires_at'])}.")
        value = json.dumps({"id": a["id"], "review_hash": a["review_hash"]})
        blocks += [
            {"type": "context", "elements": [{"type": "mrkdwn", "text": note}]},
            {"type": "actions", "block_id": "decide", "elements": [
                {"type": "button", "action_id": "approve", "style": "primary", "value": value,
                 "text": {"type": "plain_text", "text": "Approve"}},
                {"type": "button", "action_id": "deny", "style": "danger", "value": value,
                 "text": {"type": "plain_text", "text": "Deny"}},
            ]},
        ]
    else:
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": _clip(final_text(a))}})
    fallback = f"OpsMesh approval {status}: {a['tool']} on {a['target']} (risk {a['risk']}, incident {a.get('incident_id')})"
    return {"text": fallback, "blocks": blocks}


FINAL_EMOJI = {"executed": ":white_check_mark:", "denied": ":no_entry:", "expired": ":hourglass:",
               "failed": ":x:", "unknown": ":warning:", "executing": ":arrows_counterclockwise:"}


def final_text(a: dict[str, Any]) -> str:
    who = a.get("decided_by_name") or a.get("decided_by") or "nobody"
    status = a["status"]
    emoji = FINAL_EMOJI.get(status, "")
    if status == "executed":
        result = a.get("result") or {}
        return f"{emoji} *Approved by {esc(who)}* ({esc(a.get('decided_by'))}) and *executed* by the gateway.\n" \
               f"{esc(result.get('summary') or a.get('message') or '')}"
    if status == "denied":
        return f"{emoji} *{esc(a.get('message') or 'Denied')}*"
    if status == "expired":
        return f"{emoji} *Expired*: nobody approved it before {esc(a.get('expires_at'))}. Nothing was changed."
    if status == "unknown":
        return f"{emoji} *Outcome unknown* after approval by {esc(who)}: {esc(a.get('message'))}"
    return f"{emoji} *{status.capitalize()}* (approved by {esc(who)}): {esc(a.get('message'))}"


def confirm_modal(a: dict[str, Any], channel: str | None, ts: str | None) -> dict[str, Any]:
    meta = json.dumps({"id": a["id"], "review_hash": a["review_hash"], "channel": channel, "ts": ts})
    return {
        "type": "modal", "callback_id": "confirm_approve", "private_metadata": meta,
        "title": {"type": "plain_text", "text": "Confirm a high-risk change"},
        "submit": {"type": "plain_text", "text": "Approve"},
        "close": {"type": "plain_text", "text": "Cancel"},
        "blocks": [
            {"type": "section", "fields": header_fields(a)},
            {"type": "section", "text": {"type": "mrkdwn", "text": "*Dry-run diff*\n" + diff_text(a.get("diff", []), None)}},
            {"type": "input", "block_id": "typed", "label": {"type": "plain_text",
                                                             "text": f"Type the deployment name ({a.get('confirm_text')}) to confirm"},
             "element": {"type": "plain_text_input", "action_id": "value"}},
        ],
    }
