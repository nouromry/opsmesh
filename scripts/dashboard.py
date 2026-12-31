"""Open the read-only OpsMesh dashboard: mints a viewer token with your key and prints the link.

    python scripts/dashboard.py              # 8 hours (the maximum)
    python scripts/dashboard.py --hours 1 --open

The token is signed with your own key (.keys/humans/$OPSMESH_HUMAN.pem) but has kind "viewer": the
gateway lets it read /api/* and nothing else (no approving, no kill switch, no policy change, no
agent). It travels in the URL fragment (#token=...), which browsers never send to a server; the
dashboard moves it to sessionStorage at once and removes it from the address bar. Closing the tab
forgets it. Anyone holding the link can read the dashboard until it expires: do not paste it anywhere.
"""

from __future__ import annotations

import argparse
import os
import sys
import webbrowser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # runs without `pip install -e .`

from agents.common.auth import VIEWER_TTL_S, CredentialError, HumanAuth  # noqa: E402

GATEWAY_URL = os.getenv("OPSMESH_GATEWAY", "http://localhost:8300").rstrip("/")


def dashboard_link(gateway: str, token: str, page: str = "") -> str:
    return f"{gateway.rstrip('/')}/dashboard/{page.lstrip('/')}#token={token}"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Print a link to the read-only OpsMesh dashboard.")
    p.add_argument("--hours", type=float, default=VIEWER_TTL_S / 3600, help="token lifetime (at most 8)")
    p.add_argument("--gateway", default=GATEWAY_URL, help="default: %(default)s")
    p.add_argument("--page", default="", help="e.g. approvals/?id=apr-... or incident/?id=inc-...")
    p.add_argument("--open", action="store_true", help="open it in the default browser")
    args = p.parse_args(argv)
    if not 0 < args.hours <= VIEWER_TTL_S / 3600:
        p.error(f"--hours must be more than 0 and at most {VIEWER_TTL_S // 3600}")
    try:
        auth = HumanAuth.from_keys()
    except CredentialError as e:
        print(e, file=sys.stderr)
        return 1
    link = dashboard_link(args.gateway, auth.viewer(int(args.hours * 3600)), args.page)
    print(f"Read-only dashboard for {auth.human}, valid {args.hours:g} h:\n{link}")
    if args.open:
        webbrowser.open(link)
    return 0


if __name__ == "__main__":
    sys.exit(main())
