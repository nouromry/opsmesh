"""Static checks on k8s/ that need no cluster: limits, pinned images, least-privilege RBAC."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).parents[1]
K8S = ROOT / "k8s"
MEMORY_BUDGET_MI = 2600  # sum of all memory limits; the machine this targets has ~4 GB free


def objects():
    for f in sorted(K8S.rglob("*.yaml")):
        if f.name != "kustomization.yaml":
            for doc in yaml.safe_load_all(f.read_text(encoding="utf-8")):
                if doc:
                    yield f.relative_to(K8S).as_posix(), doc


def containers():
    for path, obj in objects():
        if obj["kind"] == "Deployment":
            for c in obj["spec"]["template"]["spec"]["containers"]:
                yield path, obj, c


def mebibytes(q: str) -> float:
    n, unit = re.fullmatch(r"(\d+)(Mi|Gi)", q).groups()
    return int(n) * (1024 if unit == "Gi" else 1)


def test_every_container_has_requests_and_a_memory_limit():
    for path, _, c in containers():
        res = c.get("resources", {})
        assert "memory" in res.get("limits", {}) and "memory" in res.get("requests", {}), (path, c["name"])


def test_total_memory_limits_fit_the_budget():
    total = sum(mebibytes(c["resources"]["limits"]["memory"]) for _, _, c in containers())
    assert total <= MEMORY_BUDGET_MI, f"{total}Mi of limits"


def test_images_are_pinned():
    for path, _, c in containers():
        image = c["image"]
        assert ":" in image and not image.endswith(":latest"), (path, image)


def test_containers_run_as_non_root_without_privilege_escalation():
    for path, obj, c in containers():
        pod = obj["spec"]["template"]["spec"].get("securityContext", {})
        assert pod.get("runAsNonRoot") is True, path
        assert c["securityContext"]["allowPrivilegeEscalation"] is False, (path, c["name"])


def test_shop_memory_limit_makes_the_leak_an_oomkill():
    shop = {c["name"]: c for p, _, c in containers() if p.startswith("shop/shoplite")}
    assert set(shop) == {"frontend", "checkout", "inventory"}
    assert mebibytes(shop["inventory"]["resources"]["limits"]["memory"]) < 512  # the app's leak cap


def test_rbac_is_namespaced_and_never_deletes():
    rules = []
    for path, obj in objects():
        assert obj["kind"] not in ("ClusterRole", "ClusterRoleBinding"), path
        if obj["kind"] == "Role":
            assert obj["metadata"]["namespace"] == "shop", path
            rules += [(path, r) for r in obj["rules"]]
    assert rules
    for path, rule in rules:
        assert not {"delete", "deletecollection", "*"} & set(rule["verbs"]), path
        assert "*" not in rule["resources"] and "secrets" not in rule["resources"], path


@pytest.mark.parametrize("alert", [
    "HighErrorRate", "HighLatencyP95", "MemoryLeakSuspected", "ServiceDown",
    "PodCrashLooping", "PodOOMKilled", "DeploymentReplicasUnavailable",
])
def test_alert_rules(alert):
    rules = yaml.safe_load((K8S / "observability/prometheus/alerts.yml").read_text(encoding="utf-8"))
    names = {r["alert"] for g in rules["groups"] for r in g["rules"]}
    assert alert in names


def test_docker_compose_uses_the_same_alert_rules():
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "./k8s/observability/prometheus/alerts.yml:/etc/prometheus/alerts.yml" in compose
