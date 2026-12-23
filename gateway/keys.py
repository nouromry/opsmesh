"""ES256 keys for OpsMesh. Generated locally by scripts/keys.py, never committed (.keys/ is ignored).

Layout of the key directory (default .keys/):

    gateway/issuer.pem                  issuer signing key            -> gateway only
    gateway/agent-<name>.pub.pem        each agent's public key       -> gateway
    gateway/human-<name>.pub.pem        each human's public key       -> gateway
    agents/<name>/<name>.pem            each agent's private key      -> that agent only
    humans/<name>.pem                   a human's private key         -> stays on that person's machine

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


def ensure_keys(root: Path, agents: list[str], humans: list[str]) -> list[str]:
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
    for name in agents:
        pair(root / "agents" / name / f"{name}.pem", root / "gateway" / f"agent-{name}.pub.pem")
    for name in humans:
        pair(root / "humans" / f"{name}.pem", root / "gateway" / f"human-{name}.pub.pem")
    return created


@dataclass
class GatewayKeys:
    issuer_private: bytes
    agents: dict[str, bytes] = field(default_factory=dict)  # name -> public PEM
    humans: dict[str, bytes] = field(default_factory=dict)

    @property
    def issuer_public(self) -> bytes:
        return public_pem(self.issuer_private)

    @classmethod
    def load(cls, directory: Path) -> GatewayKeys:
        """Read the gateway's key directory (flat: issuer.pem, agent-*.pub.pem, human-*.pub.pem)."""
        issuer = directory / "issuer.pem"
        if not issuer.exists():
            raise SystemExit(f"no issuer key at {issuer}; run scripts/keys.py")
        keys = cls(issuer.read_bytes())
        for path in sorted(directory.glob("*.pub.pem")):
            kind, _, name = path.name.removesuffix(".pub.pem").partition("-")
            if kind == "agent":
                keys.agents[name] = path.read_bytes()
            elif kind == "human":
                keys.humans[name] = path.read_bytes()
        return keys
