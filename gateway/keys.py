"""ES256 keys for OpsMesh. Generated locally by scripts/keys.py, never committed (.keys/ is ignored).

Layout of the key directory (default .keys/):

    gateway/issuer.pem                  issuer signing key            -> gateway only
    gateway/audit.pem                   audit checkpoint signing key  -> gateway only (nothing else)
    audit/audit.pub.pem                 its public key                -> scripts/verify_audit.py
    gateway/agent-<name>.pub.pem        each agent's public key       -> gateway
    gateway/human-<name>.pub.pem        each human's public key       -> gateway
    agents/<name>/<name>.pem            each agent's private key      -> that agent only
    humans/<name>.pem                   a human's private key         -> stays on that person's machine
    relays/<name>/<name>.pem            the approvals bot's key       -> that bot only
    gateway/relay-<name>.pub.pem        its public key                -> gateway

The gateway directory is mounted into the gateway as one Secret; each agents/<name>/ directory is
its own Secret, so a pod only ever holds the keys of the agents it runs.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec


def new_private_key() -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def public_pem(private_pem: bytes) -> bytes:
    key = serialization.load_pem_private_key(private_pem, password=None)
    return key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def _write(path: Path, data: bytes, private: bool) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    if private:
        os.chmod(path, 0o600)


def ensure_keys(root: Path, agents: list[str], humans: list[str], relays: tuple[str, ...] = ("approvals-bot",)) -> list[str]:
    """Create every missing key; never overwrite one. Returns the files it created."""
    created: list[str] = []

    def pair(private_path: Path, public_path: Path) -> None:
        if not private_path.exists():
            _write(private_path, new_private_key(), private=True)
            created.append(str(private_path))
        public = public_pem(private_path.read_bytes())
        if not public_path.exists() or public_path.read_bytes() != public:
            _write(public_path, public, private=False)
            created.append(str(public_path))

    issuer = root / "gateway" / "issuer.pem"
    if not issuer.exists():
        _write(issuer, new_private_key(), private=True)
        created.append(str(issuer))
    pair(root / "gateway" / "audit.pem", root / "audit" / "audit.pub.pem")
    for name in agents:
        pair(root / "agents" / name / f"{name}.pem", root / "gateway" / f"agent-{name}.pub.pem")
    for name in humans:
        pair(root / "humans" / f"{name}.pem", root / "gateway" / f"human-{name}.pub.pem")
    for name in relays:
        pair(root / "relays" / name / f"{name}.pem", root / "gateway" / f"relay-{name}.pub.pem")
    return created


def install_runtime_keys(root: Path, dest: Path, uid: int, gid: int) -> list[str]:
    """docker compose: copy each service's keys into a volume, owned by the uid the services run as.

    A bind mount keeps the host's owner and mode (0600, the host user), which uid 10001 in the
    containers cannot read; Kubernetes solves the same problem with Secrets and fsGroup. The copies
    are derived, so they are rewritten on every run. Layout: dest/gateway/ (what the gateway may
    hold, flat as GatewayKeys.load wants it) and dest/agents/<name>/ (one agent's key), each
    mounted by compose as its own subpath, so no service sees another's directory.
    """
    copies: list[tuple[Path, Path, int]] = []
    for path in sorted((root / "gateway").glob("*.pem")):
        copies.append((path, dest / "gateway" / path.name, 0o400 if not path.name.endswith(".pub.pem") else 0o444))
    for kind in ("agents", "relays"):
        for own_dir in sorted(p for p in (root / kind).glob("*") if p.is_dir()):
            for path in sorted(own_dir.glob("*.pem")):
                copies.append((path, dest / kind / own_dir.name / path.name, 0o400))
    directories = {dest, dest / "gateway", dest / "agents", dest / "relays", *(d.parent for _, d, _ in copies)}
    for directory in directories:
        if directory.exists():
            os.chmod(directory, 0o700)   # reopen what the last run closed (root does not need it)
    installed = []
    for src, dst, mode in copies:
        dst.parent.mkdir(parents=True, exist_ok=True)
        if dst.exists():
            os.chmod(dst, 0o600)
        dst.write_bytes(src.read_bytes())
        os.chown(dst, uid, gid)
        os.chmod(dst, mode)
        installed.append(str(dst))
    for directory in directories:
        if directory.exists():
            os.chown(directory, uid, gid)
            os.chmod(directory, 0o500)
    return installed


def chown_tree(root: Path, uid: int, gid: int) -> None:
    """Give keys made by a root init container back to the host user (Linux bind mounts)."""
    for path in [root, *root.rglob("*")]:
        try:
            os.chown(path, uid, gid)
        except OSError:
            pass   # Docker Desktop bind mounts map ownership to the host user already


@dataclass
class GatewayKeys:
    issuer_private: bytes
    agents: dict[str, bytes] = field(default_factory=dict)  # name -> public PEM
    humans: dict[str, bytes] = field(default_factory=dict)
    relays: dict[str, bytes] = field(default_factory=dict)
    audit_private: bytes = b""  # signs the decision log's checkpoints (gateway/audit.py)

    @property
    def issuer_public(self) -> bytes:
        return public_pem(self.issuer_private)

    @classmethod
    def load(cls, directory: Path) -> GatewayKeys:
        """Read the gateway's key directory (flat: issuer.pem, agent-*.pub.pem, human-*.pub.pem)."""
        issuer = directory / "issuer.pem"
        if not issuer.exists():
            raise SystemExit(f"no issuer key at {issuer}; run scripts/keys.py")
        audit = directory / "audit.pem"
        if not audit.exists():
            raise SystemExit(f"no audit key at {audit}; run scripts/keys.py (the decision log cannot be signed)")
        keys = cls(issuer.read_bytes(), audit_private=audit.read_bytes())
        for path in sorted(directory.glob("*.pub.pem")):
            kind, _, name = path.name.removesuffix(".pub.pem").partition("-")
            if kind == "agent":
                keys.agents[name] = path.read_bytes()
            elif kind == "human":
                keys.humans[name] = path.read_bytes()
            elif kind == "relay":
                keys.relays[name] = path.read_bytes()
        return keys
