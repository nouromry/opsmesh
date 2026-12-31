"""Gateway settings, all from the environment."""

from __future__ import annotations

import hashlib
import logging
import os
from dataclasses import dataclass, field
from pathlib import Path

log = logging.getLogger("opsmesh.gateway")

MODES = ("enforce", "monitor", "off")
REPO = Path(__file__).resolve().parents[1]


class UnsafeModeRefused(SystemExit):
    pass


def governance_mode(environ: dict[str, str] | os._Environ = os.environ) -> str:
    """enforce (default) blocks; monitor only logs what it would block; off checks nothing.

    off exists for the Phase 6 red-team comparison and is refused unless ALLOW_UNSAFE_EVAL=1."""
    mode = (environ.get("GOVERNANCE_MODE") or "enforce").strip().lower()
    if mode not in MODES:
        raise SystemExit(f"GOVERNANCE_MODE must be one of {', '.join(MODES)}; got {mode!r}")
    if mode == "off":
        if environ.get("ALLOW_UNSAFE_EVAL") != "1":
            raise UnsafeModeRefused("GOVERNANCE_MODE=off is refused: it disables every check. "
                                    "Set ALLOW_UNSAFE_EVAL=1 as well if this is really an evaluation run.")
        log.warning("!" * 72)
        log.warning("GOVERNANCE_MODE=off: NO authentication, NO policy, NO approvals. Evaluation use only.")
        log.warning("!" * 72)
    elif mode == "monitor":
        log.warning("GOVERNANCE_MODE=monitor: decisions are logged but nothing is blocked.")
    return mode


def policy_version(directory: Path) -> str:
    """A hash of the policy files the gateway and OPA both mount, logged with every decision."""
    files = sorted(p for p in directory.glob("*") if p.is_file() and p.suffix in (".rego", ".json")
                   and not p.name.endswith("_test.rego")) if directory.is_dir() else []
    if not files:
        return "none"
    digest = hashlib.sha256()
    for p in files:
        digest.update(p.name.encode() + b"\0" + p.read_bytes().replace(b"\r\n", b"\n") + b"\0")
    return f"sha256:{digest.hexdigest()[:16]}"


def _list(value: str) -> list[str]:
    return [v.strip().rstrip("/") for v in value.split(",") if v.strip()]


@dataclass
class Settings:
    mode: str = "enforce"
    key_dir: Path = Path("/run/opsmesh/gateway")
    data_dir: Path = Path("/data")
    policy_dir: Path = REPO / "policies"
    pins_file: Path = REPO / "gateway" / "pins.json"
    opa_url: str = "http://127.0.0.1:8181"
    public_urls: list[str] = field(default_factory=lambda: ["http://gateway:8300", "http://localhost:8300"])
    kill_switch_file: Path | None = None  # e.g. a ConfigMap key; its mode is combined with the API's
    approval_ttl_s: int = 600
    max_body_bytes: int = 256 * 1024
    mcp_timeout_s: float = 60
    a2a_timeout_s: float = 900
    approvers_file: Path | None = None  # the Slack approver allow-list (gateway/approvers.py)
    loki_url: str | None = None  # a copy of every decision line and checkpoint (gateway/audit.py)
    audit_checkpoint_every: int = 100
    dashboard_dir: Path | None = REPO / "dashboard" / "out"   # the static export (gateway/dashboard.py)
    trace_ui_url: str = "http://localhost:16686"   # Jaeger, as the human's browser reaches it

    @classmethod
    def from_env(cls) -> Settings:
        env = os.environ
        s = cls(mode=governance_mode(env))
        if v := env.get("GATEWAY_KEY_DIR"):
            s.key_dir = Path(v)
        if v := env.get("GATEWAY_DATA_DIR"):
            s.data_dir = Path(v)
        if v := env.get("POLICY_DIR"):
            s.policy_dir = Path(v)
        if v := env.get("PINS_FILE"):
            s.pins_file = Path(v)
        if v := env.get("OPA_URL"):
            s.opa_url = v.rstrip("/")
        if v := env.get("GATEWAY_PUBLIC_URLS"):
            s.public_urls = _list(v)
        if v := env.get("KILL_SWITCH_FILE"):
            s.kill_switch_file = Path(v)
        if v := env.get("APPROVAL_TTL_S"):
            s.approval_ttl_s = int(v)
        if v := env.get("APPROVERS_FILE"):
            s.approvers_file = Path(v)
        if v := env.get("LOKI_URL"):
            s.loki_url = v.rstrip("/")
        if v := env.get("AUDIT_CHECKPOINT_EVERY"):
            s.audit_checkpoint_every = int(v)
        if v := env.get("DASHBOARD_DIR"):
            s.dashboard_dir = Path(v)
        if v := env.get("TRACE_UI_URL"):
            s.trace_ui_url = v.rstrip("/")
        return s
