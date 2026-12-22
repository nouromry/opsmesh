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
        assert "create" not in rule["verbs"] and "pods/exec" not in rule["resources"], path


def test_only_k8s_mcp_may_patch_and_only_deployments():
    writers = [(p, r) for p, o in objects() if o["kind"] == "Role" for r in o["rules"]
               if set(r["verbs"]) - {"get", "list", "watch"}]
    assert [(p, r["resources"], r["verbs"]) for p, r in writers] == [
        ("shop-access.yaml", ["deployments"], ["get", "list", "watch", "patch"])]


def test_no_kustomization_moves_an_object_to_another_namespace():
    """A kustomization's `namespace:` overrides every object's own namespace, so a Role meant for
    "shop" inside k8s/opsmesh would silently land in "opsmesh" (it once did)."""
    for k in K8S.rglob("kustomization.yaml"):
        target = (yaml.safe_load(k.read_text(encoding="utf-8")) or {}).get("namespace")
        if not target:
            continue
        for f in k.parent.rglob("*.yaml"):
            for doc in yaml.safe_load_all(f.read_text(encoding="utf-8")):
                ns = (doc or {}).get("metadata", {}).get("namespace")
                assert ns in (None, target), f"{f.relative_to(K8S)}: {doc['kind']} {doc['metadata']['name']} in {ns}"


def test_every_role_grants_access_in_shop_only():
    roles = [(p, o) for p, o in objects() if o["kind"] in ("Role", "RoleBinding")]
    assert len(roles) == 6 and {p for p, _ in roles} == {"shop-access.yaml"}
    assert {o["metadata"]["namespace"] for _, o in roles} == {"shop"}


def test_write_port_is_fenced_by_a_network_policy():
    (policy,) = [o for _, o in objects() if o["kind"] == "NetworkPolicy" and o["metadata"]["name"] == "k8s-mcp"]
    rules = {r["ports"][0]["port"]: r["from"][0]["podSelector"]["matchLabels"] for r in policy["spec"]["ingress"]}
    assert rules == {8103: {"opsmesh.io/agent": "true"}, 8104: {"opsmesh.io/k8s-write": "true"}}


def test_agents_pod_reaches_both_k8s_mcp_ports_but_not_the_kubernetes_api():
    (agents,) = [o for _, o in objects() if o["kind"] == "Deployment" and o["metadata"]["name"] == "agents"]
    pod = agents["spec"]["template"]
    assert {"opsmesh.io/agent": "true", "opsmesh.io/k8s-write": "true"}.items() <= pod["metadata"]["labels"].items()
    assert pod["spec"]["automountServiceAccountToken"] is False
    env = {e["name"]: e.get("value") for e in pod["spec"]["containers"][0]["env"]}
    assert env["K8S_MCP_READ_URL"].endswith(":8103/mcp") and env["K8S_MCP_URL"].endswith(":8104/mcp")
    assert "remediation-agent:8204" in env["AGENT_URLS"]


def test_every_agent_has_its_own_service_and_public_url():
    from agents.identities import ALL

    services = {o["metadata"]["name"]: o["spec"]["ports"][0]["port"] for p, o in objects()
                if o["kind"] == "Service" and p == "opsmesh/agents.yaml"}
    assert services == {name: identity.port for name, identity in ALL.items()}
    (agents,) = [o for _, o in objects() if o["kind"] == "Deployment" and o["metadata"]["name"] == "agents"]
    env = {e["name"] for e in agents["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert {f"{n.upper().replace('-', '_')}_PUBLIC_URL" for n in ALL} <= env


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
