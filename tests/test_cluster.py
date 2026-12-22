"""Integration checks against the live k3d cluster. Skipped unless ./scripts/cluster_up.sh has run."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
CONTEXT = "k3d-opsmesh"


def kubectl(*args: str, timeout: float = 20) -> subprocess.CompletedProcess:
    exe = shutil.which("kubectl", path=f"{Path.home() / 'bin'};{Path.home() / 'bin'}") or shutil.which("kubectl")
    return subprocess.run([exe, "--context", CONTEXT, *args], capture_output=True, text=True, timeout=timeout)


def cluster_is_up() -> bool:
    try:
        return kubectl("get", "namespace", "shop", "--request-timeout=3s", timeout=10).returncode == 0
    except (OSError, TypeError, subprocess.TimeoutExpired):
        return False


pytestmark = [pytest.mark.cluster, pytest.mark.skipif(not cluster_is_up(), reason="k3d cluster 'opsmesh' is not running")]


def can_i(verb: str, resource: str, namespace: str | None = None) -> str:
    args = ["auth", "can-i", verb, resource, "--as", "system:serviceaccount:opsmesh:k8s-mcp"]
    return kubectl(*args, *(["-n", namespace] if namespace else [])).stdout.strip()


@pytest.mark.parametrize("verb,resource,namespace", [
    ("delete", "pods", "shop"), ("delete", "deployments", "shop"), ("deletecollection", "pods", "shop"),
    ("create", "pods/exec", "shop"), ("get", "secrets", "shop"), ("patch", "deployments", "kube-system"),
    ("list", "nodes", None),
])
def test_k8s_mcp_cannot(verb, resource, namespace):
    assert can_i(verb, resource, namespace) == "no"


@pytest.mark.parametrize("verb,resource", [("list", "pods"), ("get", "pods/log"), ("patch", "deployments")])
def test_k8s_mcp_can_in_shop(verb, resource):
    assert can_i(verb, resource, "shop") == "yes"


def test_delete_is_refused_by_the_api_server():
    """Not just can-i: a real delete request with the ServiceAccount's identity is forbidden."""
    out = kubectl("delete", "pod", "--all", "-n", "shop", "--dry-run=server",
                  "--as", "system:serviceaccount:opsmesh:k8s-mcp")
    assert out.returncode != 0 and "forbidden" in out.stderr.lower()


def test_shop_pods_are_running():
    out = kubectl("get", "deploy", "-n", "shop", "-o", "jsonpath={range .items[*]}{.metadata.name}={.status.availableReplicas} {end}")
    available = dict(item.split("=") for item in out.stdout.split())
    assert {k: available.get(k) for k in ("frontend", "checkout", "inventory")} == {
        "frontend": "1", "checkout": "1", "inventory": "1"}
