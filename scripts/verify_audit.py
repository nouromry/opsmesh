"""Verify the gateway's decision log: its hash chain, its signed checkpoints and, optionally, the copy in Loki.

    python scripts/verify_audit.py --from-cluster                 # copies the files out of the gateway pod
    python scripts/verify_audit.py --from-compose
    python scripts/verify_audit.py --log decisions.jsonl --checkpoints audit-checkpoints.jsonl
    python scripts/verify_audit.py --from-cluster --loki http://localhost:3100   # also against Loki

The audit public key is .keys/audit/audit.pub.pem (scripts/keys.py makes it; --key to choose another).
Reports the first broken line: edited, missing (removed), reordered, inserted, or a log cut back from
its end. --loki also catches a log cut back to an older checkpoint together with its checkpoint
file, because Loki kept its own copy of every line and checkpoint (docs/decision-log.md).

Exit codes: 0 verified, 1 broken, 2 could not check.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # runs without `pip install -e .`

from gateway.audit import Report, fetch_from_loki, verify  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
KUBE_CONTEXT = os.getenv("KUBE_CONTEXT", "k3d-opsmesh")
FILES = ("decisions.jsonl", "audit-checkpoints.jsonl")


def from_cluster(name: str) -> list[str]:
    kubectl = shutil.which("kubectl") or "kubectl"
    out = subprocess.run([kubectl, "--context", KUBE_CONTEXT, "-n", "opsmesh", "exec", "deploy/gateway", "-c", "gateway",
                          "--", "sh", "-c", f"cat /data/{name} 2>/dev/null || true"],
                         capture_output=True, text=True, encoding="utf-8", check=True)
    return out.stdout.splitlines()


def from_compose(name: str) -> list[str]:
    out = subprocess.run(["docker", "compose", "exec", "-T", "gateway", "sh", "-c", f"cat /data/{name} 2>/dev/null || true"],
                         capture_output=True, text=True, encoding="utf-8", check=True, cwd=REPO)
    return out.stdout.splitlines()


def read(path: Path | None) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines() if path and path.exists() else []


def show(report: Report) -> None:
    print(f"lines: {report.lines} (chained up to seq {report.last_seq}"
          + (f", {report.legacy_lines} format-v1 lines before the chain" if report.legacy_lines else "") + ")")
    if report.last_checkpoint:
        print(f"signed checkpoints: {report.checkpoints}; verified up to seq {report.verified_seq} "
              f"(checkpoint of {report.last_checkpoint['time']})")
    else:
        print(f"signed checkpoints: {report.checkpoints}")
    if report.unsigned_tail and not report.problems:
        print(f"{report.unsigned_tail} line(s) after the last checkpoint are chained but not signed yet")
    if report.loki_checked:
        print("Loki copy: checked")
    if report.ok:
        print("OK: the decision log is intact")
        return
    first = report.first_problem
    print(f"BROKEN: {first.detail}" if first else "BROKEN: nothing is signed")
    for p in report.problems[1:10]:
        print(f"  also: {p.detail}")


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    src = p.add_mutually_exclusive_group()
    src.add_argument("--from-cluster", action="store_true", help=f"read /data in the gateway pod ({KUBE_CONTEXT})")
    src.add_argument("--from-compose", action="store_true", help="read /data in the docker compose gateway")
    p.add_argument("--log", type=Path, help="a decisions.jsonl file")
    p.add_argument("--checkpoints", type=Path, help="its audit-checkpoints.jsonl (default: next to --log)")
    p.add_argument("--key", type=Path, default=REPO / ".keys" / "audit" / "audit.pub.pem", help="audit public key")
    p.add_argument("--loki", metavar="URL", help="also compare with the copy the gateway shipped to Loki")
    p.add_argument("--since-hours", type=float, default=24 * 7, help="how far back to read Loki (default 168)")
    p.add_argument("--save", type=Path, metavar="DIR", help="keep the copied files here (with --from-*)")
    p.add_argument("--json", action="store_true", help="print the report as JSON")
    args = p.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")

    try:
        public = args.key.read_bytes()
    except OSError:
        print(f"no audit public key at {args.key} (scripts/keys.py makes it)", file=sys.stderr)
        return 2
    try:
        if args.from_cluster or args.from_compose:
            fetch = from_cluster if args.from_cluster else from_compose
            lines, checkpoints = fetch(FILES[0]), fetch(FILES[1])
            if args.save:
                args.save.mkdir(parents=True, exist_ok=True)
                for name, content in zip(FILES, (lines, checkpoints), strict=True):
                    (args.save / name).write_text("".join(x + "\n" for x in content), encoding="utf-8", newline="\n")
        elif args.log:
            lines = read(args.log)
            checkpoints = read(args.checkpoints or args.log.parent / FILES[1])
        else:
            p.error("say where the log is: --from-cluster, --from-compose or --log")
        loki = fetch_from_loki(args.loki, time.time() - args.since_hours * 3600) if args.loki else None
    except (subprocess.CalledProcessError, FileNotFoundError, httpx.HTTPError) as e:
        print(f"could not read the log: {e}", file=sys.stderr)
        return 2
    report = verify(lines, checkpoints, public, loki)
    if args.json:
        print(json.dumps(report.summary(), indent=2))
    else:
        show(report)
    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
