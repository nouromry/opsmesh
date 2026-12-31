"""python -m approvals_bot  (Socket Mode: connects out to Slack, listens on no port)

Environment (tokens only from the environment or a Secret, never from a file in the repo):
    SLACK_BOT_TOKEN      xoxb-...  (chat:write)
    SLACK_APP_TOKEN      xapp-...  (connections:write, for Socket Mode)
    SLACK_CHANNEL        channel to post to, e.g. #opsmesh-approvals (invite the bot first)
    GATEWAY_URL          default http://gateway:8300
    RELAY_KEY_DIR        default /run/opsmesh/keys (holds approvals-bot.pem only)
    DASHBOARD_URL        for the "full diff" link, e.g. http://localhost:8300/dashboard
    POLL_S               how often to look for new approvals (default 3)
"""

from __future__ import annotations

import logging
import os
import sys
import threading
import time

from approvals_bot.bot import ApprovalsBot
from approvals_bot.relay import RelayClient

log = logging.getLogger("opsmesh.approvals_bot")


def poll(bot: ApprovalsBot, every_s: float, stop: threading.Event) -> None:
    while not stop.wait(every_s):
        try:
            bot.sync()
        except Exception as e:   # the gateway restarting, a network blip: try again next round
            log.warning("sync failed: %s", e)


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    for noisy in ("slack_bolt", "slack_sdk", "httpx"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    env = os.environ
    missing = [k for k in ("SLACK_BOT_TOKEN", "SLACK_APP_TOKEN", "SLACK_CHANNEL") if not env.get(k)]
    if missing:
        print(f"approvals-bot: set {', '.join(missing)} (see README: Slack setup)", file=sys.stderr)
        return 1

    from slack_bolt import App
    from slack_bolt.adapter.socket_mode import SocketModeHandler

    app = App(token=env["SLACK_BOT_TOKEN"])
    bot = ApprovalsBot(app.client, RelayClient.from_env(env), env["SLACK_CHANNEL"], env.get("DASHBOARD_URL"))

    @app.action("approve")
    @app.action("deny")
    def clicked(ack, body):
        ack()   # within Slack's 3 seconds; the gateway may take longer
        bot.on_button(body)

    @app.view("confirm_approve")
    def confirmed(ack, body):
        errors = bot.on_modal_check(body)
        if errors:
            ack(response_action="errors", errors=errors)
            return
        ack()
        bot.on_modal(body)

    stop = threading.Event()
    threading.Thread(target=poll, args=(bot, float(env.get("POLL_S", "3")), stop), daemon=True).start()
    log.info("approvals-bot relaying approvals to %s via %s", env["SLACK_CHANNEL"], bot.gateway.url)
    try:
        SocketModeHandler(app, env["SLACK_APP_TOKEN"]).start()
    finally:
        stop.set()
        time.sleep(0.1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
