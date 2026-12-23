"""Create the OpsMesh keys that are missing (ES256). Existing keys are never overwritten.

    python scripts/keys.py                 # .keys/ in the repo (ignored by git)
    python scripts/keys.py --dir /keys     # the docker compose init step

cluster_up.sh runs this and turns the result into Kubernetes Secrets. Layout: gateway/keys.py.
The human key (humans/<name>.pem) stays on this machine: scripts/investigate.py and
scripts/approve.py sign with it, and nothing in the cluster ever gets it.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # runs without `pip install -e .`

from agents.identities import ALL  # noqa: E402
from gateway.keys import ensure_keys  # noqa: E402

DEFAULT_DIR = Path(__file__).resolve().parents[1] / ".keys"


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--dir", type=Path, default=Path(os.getenv("OPSMESH_KEYS", DEFAULT_DIR)))
    p.add_argument("--human", action="append", default=None,
                   help="approver name (default: $OPSMESH_HUMAN or 'operator'); repeat for several")
    args = p.parse_args()
    humans = args.human or [os.getenv("OPSMESH_HUMAN", "operator")]
    created = ensure_keys(args.dir, sorted(ALL), humans)
    for path in created:
        print(f"created {path}")
    print(f"keys ready in {args.dir} ({len(created)} new)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
