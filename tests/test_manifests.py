"""Static checks on k8s/ that need no cluster: limits, pinned images, least-privilege RBAC."""

from __future__ import annotations

import re
from pathlib import Path

import ipaddress
import json

import pytest
import yaml

from scripts import egress_ranges

ROOT = Path(__file__).parents[1]
K8S = ROOT / "k8s"
MEMORY_BUDGET_MI = 3200  # sum of all memory limits (real use about 2 GB); the target machine has ~4 GB free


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


def deployment(name):
    (d,) = [o for _, o in objects() if o["kind"] == "Deployment" and o["metadata"]["name"] == name]
    return d


def env_of(name, container=0):
    return {e["name"]: e.get("value") for e in deployment(name)["spec"]["template"]["spec"]["containers"][container]["env"]}


AGENT_PODS = {"agents-readonly": {"incident-commander", "metrics-agent", "logs-agent"},
              "remediation-agent": {"remediation-agent"}}


def test_only_the_gateway_reaches_mcp_servers_and_agents():
    policies = {o["metadata"]["name"]: o["spec"] for _, o in objects() if o["kind"] == "NetworkPolicy"}
    assert set(policies) == {"mcp-servers-from-gateway-only", "agents-from-gateway-only", "approvals-bot-no-ingress",
                             "agents-egress", "agents-egress-ollama", "jaeger-ingress"}
    for tested_elsewhere in ("approvals-bot-no-ingress", "agents-egress", "agents-egress-ollama", "jaeger-ingress"):
        policies.pop(tested_elsewhere)
    mcp = policies["mcp-servers-from-gateway-only"]
    assert mcp["podSelector"]["matchExpressions"][0]["values"] == ["metrics-mcp", "logs-mcp", "k8s-mcp"]
    for spec in policies.values():
        assert spec["policyTypes"] == ["Ingress"]
        assert [r["from"] for r in spec["ingress"]] == [[{"podSelector": {"matchLabels": {"app": "gateway"}}}]]
    for name in AGENT_PODS:
        assert deployment(name)["spec"]["template"]["metadata"]["labels"]["opsmesh.io/agent"] == "true"


def test_agents_know_only_the_gateway():
    for name, agents in AGENT_PODS.items():
        pod = deployment(name)["spec"]["template"]
        assert pod["spec"]["automountServiceAccountToken"] is False
        env = env_of(name)
        assert set(env["AGENTS"].split(",")) == agents
        urls = {k: v for k, v in env.items() if k.endswith("_URL") and k not in ("GATEWAY_URL",) and v}
        urls |= {"AGENT_URLS": env.get("AGENT_URLS")} if env.get("AGENT_URLS") else {}
        for key, value in urls.items():
            for url in value.split(","):
                assert url.startswith(("http://gateway:8300/", "http://localhost:8300/")), (name, key, url)
        assert env["GATEWAY_URL"] == "http://gateway:8300"


def test_card_urls_are_gateway_urls_the_gateway_accepts():
    from agents.identities import ALL

    accepted = env_of("gateway")["GATEWAY_PUBLIC_URLS"].split(",")
    for pod, agents in AGENT_PODS.items():
        env = env_of(pod)
        for name in agents:
            url = env[f"{name.upper().replace('-', '_')}_PUBLIC_URL"]
            assert any(url == f"{base}/a2a/{name}" for base in accepted), url
    assert set().union(*AGENT_PODS.values()) == set(ALL)


def test_each_agent_pod_mounts_only_its_own_keys():
    secrets = {}
    for name in AGENT_PODS:
        volumes = deployment(name)["spec"]["template"]["spec"]["volumes"]
        secrets[name] = [v["secret"]["secretName"] for v in volumes if "secret" in v]
    assert secrets == {"agents-readonly": ["agent-keys-readonly"], "remediation-agent": ["agent-key-remediation"]}
    script = (ROOT / "scripts/cluster_up.sh").read_text(encoding="utf-8")
    remediation = next(line for line in script.splitlines() if line.startswith("secret agent-key-remediation"))
    readonly = next(line for line in script.splitlines() if line.startswith("secret agent-keys-readonly"))
    assert remediation.count("--from-file") == 1 and "remediation-agent.pem" in remediation
    assert "remediation" not in readonly
    gateway = next(line for line in script.splitlines() if line.startswith("secret gateway-keys"))
    assert gateway.split()[-1] == "--from-file=.keys/gateway"  # public keys and the issuer key, no agent key


def test_every_agent_has_its_own_cluster_internal_service():
    from agents.identities import ALL

    services = {o["metadata"]["name"]: o["spec"] for p, o in objects()
                if o["kind"] == "Service" and p == "opsmesh/agents.yaml"}
    assert {n: s["ports"][0]["port"] for n, s in services.items()} == {n: i.port for n, i in ALL.items()}
    assert all(s.get("type", "ClusterIP") == "ClusterIP" for s in services.values())
    for pod, agents in AGENT_PODS.items():
        for name in agents:
            assert services[name]["selector"] == {"app": pod}


def test_the_gateway_is_the_only_way_in_from_this_machine():
    node_ports = {o["metadata"]["name"]: o for p, o in objects()
                  if o["kind"] == "Service" and o["spec"].get("type") == "NodePort"}
    assert set(node_ports) == {"gateway", "prometheus", "grafana", "jaeger"}
    # Jaeger: its UI and OTLP (for investigate.py's root span) only. It calls nothing, it only stores spans.
    assert {p["name"] for p in node_ports["jaeger"]["spec"]["ports"]} == {"ui", "otlp-http"}
    script = (ROOT / "scripts/cluster_up.sh").read_text(encoding="utf-8")
    assert "127.0.0.1:8300:30830" in script and "8201" not in script
    mapped = re.findall(r'-p "([^"]+)"', script)
    assert all(m.startswith("127.0.0.1:") for m in mapped) and len(mapped) == 5   # this machine only


def test_opa_is_a_localhost_sidecar_and_the_gateway_fails_closed():
    gw = deployment("gateway")
    assert gw["spec"]["replicas"] == 1 and gw["spec"]["strategy"] == {"type": "Recreate"}
    gateway, opa = gw["spec"]["template"]["spec"]["containers"]
    assert "--addr=127.0.0.1:8181" in opa["args"] and "--ignore=.*" in opa["args"]
    assert env_of("gateway")["GOVERNANCE_MODE"] == "enforce" and env_of("gateway")["OPA_URL"] == "http://127.0.0.1:8181"
    assert gateway["readinessProbe"]["httpGet"]["path"] == "/ready"
    volumes = {v["name"]: v for v in gw["spec"]["template"]["spec"]["volumes"]}
    assert "persistentVolumeClaim" in volumes["data"]  # the decision log outlives the pod


def test_the_approvals_bot_holds_only_its_key_and_the_slack_tokens_and_accepts_no_connection():
    bot = deployment("approvals-bot")
    spec = bot["spec"]["template"]["spec"]
    assert bot["spec"]["replicas"] == 0   # cluster_up.sh starts it only when .env.slack exists
    assert spec["automountServiceAccountToken"] is False
    secrets = {v["secret"]["secretName"] for v in spec["volumes"] if "secret" in v}
    (c,) = spec["containers"]
    secrets |= {e["secretRef"]["name"] for e in c.get("envFrom", [])}
    assert secrets == {"relay-key-approvals-bot", "slack-tokens"}
    assert "ports" not in c and c["securityContext"]["readOnlyRootFilesystem"] is True
    policies = {o["metadata"]["name"]: o for _, o in objects() if o["kind"] == "NetworkPolicy"}
    no_ingress = policies["approvals-bot-no-ingress"]["spec"]
    assert no_ingress["podSelector"] == {"matchLabels": {"app": "approvals-bot"}} and "ingress" not in no_ingress
    script = (ROOT / "scripts/cluster_up.sh").read_text(encoding="utf-8")
    assert "--from-env-file=.env.slack" in script and "approvals-bot.pem" in script
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    svc = compose["services"]["approvals-bot"]
    assert svc["profiles"] == ["slack"] and svc["env_file"] == [{"path": ".env.slack", "required": False}]
    assert [v["volume"]["subpath"] for v in svc["volumes"]] == ["relays/approvals-bot"] and "ports" not in svc


def test_slack_tokens_never_reach_the_agents():
    """Agents read .env (env_file, Secret llm-env); the Slack tokens live in .env.slack."""
    example = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert "SLACK_BOT_TOKEN=" not in example and "xoxb" not in example
    assert "SLACK_BOT_TOKEN=" in (ROOT / ".env.slack.example").read_text(encoding="utf-8")
    ignored = (ROOT / ".gitignore").read_text(encoding="utf-8").split()
    assert ".env.slack" in ignored and "config/approvers.json" in ignored


def test_only_the_approvals_bot_ever_gets_the_slack_tokens():
    """.env.slack: ignored by git, never in a build context, read by one compose service and one Secret,
    and that Secret is mounted by the bot's pod only."""
    ignored = (ROOT / ".gitignore").read_text(encoding="utf-8").split()
    assert ".env.slack" in ignored
    context = (ROOT / ".dockerignore").read_text(encoding="utf-8").split()
    assert {".env", ".env.*", ".keys", "config/approvers.json"} <= set(context)   # Docker patterns match exactly
    for dockerfile in ROOT.glob("**/Dockerfile"):
        if ".venv" in dockerfile.parts or "node_modules" in dockerfile.parts:
            continue
        for line in dockerfile.read_text(encoding="utf-8").splitlines():
            assert not re.match(r"\s*(COPY|ADD)\s+(--\S+\s+)*\.\s", line + " "), f"{dockerfile}: {line} copies everything"
            assert ".env" not in line or not line.lstrip().startswith(("COPY", "ADD")), f"{dockerfile}: {line}"
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    readers = {name for name, svc in compose["services"].items()
               if ".env.slack" in json.dumps(svc.get("env_file", [])) or "SLACK_" in json.dumps(svc.get("environment", {}))}
    assert readers == {"approvals-bot"}
    assert ".env\"" not in json.dumps(compose["services"]["approvals-bot"].get("env_file"))   # nor the agents' .env
    holders = {obj["metadata"]["name"] for _, obj in objects() if "slack-tokens" in json.dumps(obj)}
    assert holders == {"approvals-bot"}
    script = (ROOT / "scripts/cluster_up.sh").read_text(encoding="utf-8")
    reads = [line.strip() for line in script.splitlines() if "--from-env-file=.env.slack" in line]
    assert reads == ["secret slack-tokens --from-env-file=.env.slack"]


def test_the_gateway_ships_its_log_and_checkpoints_to_loki():
    assert env_of("gateway")["LOKI_URL"] == "http://loki.observability:3100"
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    assert compose["services"]["gateway"]["environment"]["LOKI_URL"] == "http://loki:3100"


def test_docker_compose_agents_cannot_reach_the_mcp_servers():
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    services = compose["services"]
    agents = ["metrics-agent", "logs-agent", "incident-commander"]
    for name in agents:
        assert services[name].get("networks", compose["x-agent"]["networks"]) == ["agents", "agent-traces"]
        assert "ports" not in services[name]
    members = {n for n, s in services.items() if "agents" in (s.get("networks") or [])}
    assert members == {"gateway"} | set(agents)



def test_docker_compose_mounts_each_service_only_its_own_keys():
    """Only the one-shot keys step sees ./.keys; each service mounts its own subpath of runtime-keys."""
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    services = compose["services"]
    for name, svc in services.items():
        binds = [v for v in svc.get("volumes", []) if isinstance(v, str) and v.startswith("./.keys")]
        assert binds == ([] if name != "keys" else ["./.keys:/keys"]), name
    def subpaths(name):
        return [v["volume"]["subpath"] for v in services[name].get("volumes", [])
                if isinstance(v, dict) and v.get("source") == "runtime-keys" and v.get("read_only")]
    assert subpaths("gateway") == ["gateway"]
    for agent in ["metrics-agent", "logs-agent", "incident-commander"]:
        assert subpaths(agent) == [f"agents/{agent}"]
    assert compose["x-agent"]["user"] == "10001:10001" and services["keys"]["network_mode"] == "none"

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


def test_every_opsmesh_service_traces_to_jaeger_and_jaeger_is_pinned_and_bounded():
    endpoint = "http://jaeger.observability:4318"
    for name in ("gateway", "agents-readonly", "remediation-agent", "metrics-mcp", "logs-mcp", "k8s-mcp"):
        assert env_of(name)["OTEL_EXPORTER_OTLP_ENDPOINT"] == endpoint, name
        assert "OTEL_CAPTURE_PROMPTS" not in env_of(name), name   # prompts never leave a pod by default
    jaeger = deployment("jaeger")
    (c,) = jaeger["spec"]["template"]["spec"]["containers"]
    assert re.fullmatch(r"jaegertracing/jaeger:2\.\d+\.\d+@sha256:[0-9a-f]{64}", c["image"])
    assert c["resources"]["limits"]["memory"] == "128Mi"
    config = yaml.safe_load((K8S / "observability/jaeger/jaeger.yml").read_text(encoding="utf-8"))
    assert config["extensions"]["jaeger_storage"]["backends"]["memstore"]["memory"]["max_traces"] <= 5000
    assert list(config["receivers"]["otlp"]["protocols"]) == ["http"]
    grafana = (K8S / "observability/grafana.yaml").read_text(encoding="utf-8")
    assert "type: jaeger" in grafana and "datasourceUid: jaeger" in grafana   # Loki line -> trace


# ---------- no path from an agent to an MCP server except through the gateway ----------

def compose_networks() -> tuple[dict, dict[str, set[str]]]:
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    services = compose["services"]
    nets = {n: set(s.get("networks") or (["default"] if s.get("network_mode") is None else [])) for n, s in services.items()}
    return services, nets


def kinds(services) -> tuple[set[str], set[str]]:
    """Agents and MCP servers, found by the code they run, not by their names."""
    cmd = {n: " ".join(s.get("command") or []) for n, s in services.items()}
    agents = {n for n, c in cmd.items() if " agents." in f" {c}"}
    mcp = {n for n, c in cmd.items() if " mcp_servers." in f" {c}"}
    return agents, mcp


def test_no_agent_container_shares_a_network_with_an_mcp_server():
    services, nets = compose_networks()
    agents, mcp = kinds(services)
    assert agents == {"metrics-agent", "logs-agent", "incident-commander"} and mcp == {"metrics-mcp", "logs-mcp"}
    for a in agents:
        for m in mcp:
            assert not nets[a] & nets[m], f"{a} and {m} share {nets[a] & nets[m]}"


def test_whatever_an_agent_can_reach_is_the_gateway_or_the_ingest_only_trace_relay():
    services, nets = compose_networks()
    agents, mcp = kinds(services)
    neighbours = {n for n in services if n not in agents and any(nets[n] & nets[a] for a in agents)}
    assert neighbours == {"gateway", "trace-relay"}
    # trace-relay: OTLP in, OTLP out to Jaeger. No query API, no storage, no published port.
    relay = services["trace-relay"]
    assert "ports" not in relay and relay["image"] == services["jaeger"]["image"]
    config = yaml.safe_load((ROOT / "observability/jaeger/trace-relay.yml").read_text(encoding="utf-8"))
    assert config["service"]["extensions"] == ["healthcheckv2"]
    assert config["service"]["pipelines"] == {"traces": {"receivers": ["otlp"], "processors": ["memory_limiter", "batch"],
                                                         "exporters": ["otlp_http"]}}
    assert config["exporters"] == {"otlp_http": {"endpoint": "http://jaeger:4318"}}
    assert not nets["trace-relay"] & set().union(*(nets[m] for m in mcp))
    assert nets["jaeger"] & nets["trace-relay"] and not nets["jaeger"] & nets[next(iter(agents))]
    for a in agents:
        assert services[a]["environment"]["OTEL_EXPORTER_OTLP_ENDPOINT"] == "http://trace-relay:4318"


def policies() -> dict[str, dict]:
    return {o["metadata"]["name"]: o["spec"] for _, o in objects() if o["kind"] == "NetworkPolicy"}


POD_CIDR, SERVICE_CIDR = "10.42.0.0/16", "10.43.0.0/16"   # k3s defaults; cluster_up.sh does not change them


def test_cluster_agents_may_connect_only_to_the_gateway_dns_jaeger_ingest_and_outside():
    assert "cluster-cidr" not in (ROOT / "scripts/cluster_up.sh").read_text(encoding="utf-8")
    egress = policies()["agents-egress"]
    assert egress["podSelector"] == {"matchLabels": {"opsmesh.io/agent": "true"}} and egress["policyTypes"] == ["Egress"]
    allowed = []
    for rule in egress["egress"]:
        ports = sorted(p["port"] for p in rule["ports"])   # every rule names its ports
        (peer,) = rule["to"]
        if "ipBlock" in peer:
            assert peer["ipBlock"]["cidr"] == "0.0.0.0/0"
            allowed.append(("internet", tuple(ports)))
        else:
            ns = (peer.get("namespaceSelector") or {}).get("matchLabels", {}).get("kubernetes.io/metadata.name", "opsmesh")
            app = peer["podSelector"]["matchLabels"]
            allowed.append((ns, tuple(sorted(app.values())), tuple(ports)))
    assert sorted(allowed, key=str) == sorted([
        ("opsmesh", ("gateway",), (8300,)),
        ("kube-system", ("kube-dns",), (53, 53)),
        ("observability", ("jaeger",), (4318,)),
        ("internet", (443,)),
    ], key=str)
    agent_pods = [deployment(n) for n in AGENT_PODS]
    assert all(d["spec"]["template"]["metadata"]["labels"]["opsmesh.io/agent"] == "true" for d in agent_pods)


def test_cluster_jaeger_query_api_is_for_grafana_and_this_machine_only():
    spec = policies()["jaeger-ingress"]
    assert spec["podSelector"] == {"matchLabels": {"app": "jaeger"}} and spec["policyTypes"] == ["Ingress"]
    for rule in spec["ingress"]:
        ports = {p["port"] for p in rule["ports"]}
        (peer,) = rule["from"]
        if 16686 in ports:   # the query API: Grafana's pod, or not a pod at all
            assert peer == {"podSelector": {"matchLabels": {"app": "grafana"}}} or (
                peer["ipBlock"]["cidr"] == "0.0.0.0/0" and POD_CIDR in peer["ipBlock"]["except"]), peer
        if "namespaceSelector" in peer:   # OpsMesh pods, agents included: spans in, nothing else
            assert ports == {4318}


# ---------- agents reach the internet, not the node, the host or the Kubernetes API ----------

NOT_INTERNET = {   # what agents must never reach on 443, whatever Docker picked at runtime
    "pod": "10.42.7.9", "Service": "10.43.0.1", "k3d node (Docker network)": "172.18.0.2",
    "another Docker network": "172.29.0.3", "Docker Desktop host": "192.168.65.254", "older Docker Desktop host": "192.168.65.2",
    "LAN": "192.168.1.20", "loopback": "127.0.0.1", "metadata": "169.254.169.254", "CGNAT": "100.64.0.1",
}


def test_cluster_agents_reach_443_on_public_addresses_only():
    block = egress_ranges.internet_rule({"spec": policies()["agents-egress"]})
    for what, ip in NOT_INTERNET.items():
        assert egress_ranges.excluded(block, ip), f"agents could reach the {what} ({ip}) on 443"
    for public in ("142.250.74.106", "34.117.59.81", "1.1.1.1"):   # e.g. Google's APIs
        assert not egress_ranges.excluded(block, public), public
    # every exception is a non-public range, so nothing on the internet is cut off by mistake
    assert all(not (n := ipaddress.ip_network(e)).is_global or n.is_multicast for e in block["except"]), block["except"]


def test_cluster_agents_reach_ollama_on_one_address_closed_until_cluster_up_sets_it():
    spec = policies()["agents-egress-ollama"]
    assert spec["podSelector"] == {"matchLabels": {"opsmesh.io/agent": "true"}} and spec["policyTypes"] == ["Egress"]
    (rule,) = spec["egress"]
    assert rule["ports"] == [{"port": 11434}]
    (peer,) = rule["to"]
    placeholder = ipaddress.ip_network(peer["ipBlock"]["cidr"])
    assert placeholder.prefixlen == 32 and placeholder.subnet_of(ipaddress.ip_network("192.0.2.0/24"))   # TEST-NET-1
    assert "except" not in peer["ipBlock"]
    up = (ROOT / "scripts/cluster_up.sh").read_text(encoding="utf-8")
    assert "egress_ranges.py" in up and "patch networkpolicy agents-egress-ollama" in up
    assert up.index("egress_ranges.py") < up.index("patch networkpolicy agents-egress-ollama")


def test_cluster_up_refuses_node_or_host_ips_the_443_rule_would_let_agents_reach():
    policy = {"spec": policies()["agents-egress"]}
    assert egress_ranges.check(policy, "192.168.65.254", ["172.18.0.2"]) == []
    assert egress_ranges.check(policy, "-", ["172.18.0.2"]) == []   # host not resolved: Ollama stays closed
    assert "node 8.8.4.4" in " ".join(egress_ranges.check(policy, "192.168.65.254", ["8.8.4.4"]))
    assert "public address" in " ".join(egress_ranges.check(policy, "8.8.8.8", ["172.18.0.2"]))
    assert "no node IP" in " ".join(egress_ranges.check(policy, "-", []))
    # the Phase 4 rule (pod and Service CIDRs only) would have let agents reach the node and the host
    old = {"spec": {"egress": [{"to": [{"ipBlock": {"cidr": "0.0.0.0/0", "except": [POD_CIDR, SERVICE_CIDR]}}],
                                "ports": [{"port": 443}]}]}}
    problems = " ".join(egress_ranges.check(old, "192.168.65.254", ["172.18.0.2"]))
    assert "node 172.18.0.2" in problems and "host" in problems and "metadata" in problems


def test_egress_ranges_prints_the_ollama_cidr_or_fails(capsys):
    policy = json.dumps({"spec": policies()["agents-egress"]})
    assert egress_ranges.main([policy, "192.168.65.254", "172.18.0.2"]) == 0
    assert egress_ranges.main([policy, "-", "172.18.0.2"]) == 0
    assert egress_ranges.main([policy, "8.8.8.8", "172.18.0.2"]) == 1
    assert capsys.readouterr().out.splitlines()[:2] == ["192.168.65.254/32", "-"]


API_USERS = {"k8s-mcp", "prometheus", "kube-state-metrics"}   # the only pods that talk to the Kubernetes API


def pod_templates():
    for path, obj in objects():
        if obj["kind"] in ("Deployment", "StatefulSet", "DaemonSet", "Job"):
            yield path, obj["metadata"]["name"], obj["spec"]["template"]["spec"]
        elif obj["kind"] == "CronJob":
            yield path, obj["metadata"]["name"], obj["spec"]["jobTemplate"]["spec"]["template"]["spec"]
        else:
            assert obj["kind"] != "Pod", f"{path}: a bare Pod"


def test_only_pods_that_need_the_kubernetes_api_get_a_service_account_token():
    seen = set()
    for path, name, spec in pod_templates():
        seen.add(name)
        if name in API_USERS:   # its own ServiceAccount (bound by Roles in shop-access.yaml), never "default"
            assert spec.get("serviceAccountName") == name, (path, name)
            assert spec.get("automountServiceAccountToken") is not False, (path, name)
        else:
            assert spec.get("automountServiceAccountToken") is False, f"{path}: {name} would get a token it does not need"
            assert spec.get("serviceAccountName", "default") == "default", (path, name)
    assert API_USERS | set(AGENT_PODS) | {"gateway", "approvals-bot", "metrics-mcp", "logs-mcp"} <= seen


def test_check_netpol_probes_the_kubernetes_api_the_node_the_host_and_the_internet():
    script = (ROOT / "scripts/check_netpol.sh").read_text(encoding="utf-8")
    for probe in ('BLOCKED "$dep -> Kubernetes API (kubernetes.default)"', 'BLOCKED "$dep -> Kubernetes API by Service IP',
                  "for port in 443 6443 10250", 'BLOCKED "$dep -> host $HOST_IP:443"', 'BLOCKED "$dep -> metadata address',
                  'REACHED "$dep -> internet on 443', 'no_token "$dep" "$ctr" no', "no_token k8s-mcp k8s-mcp yes"):
        assert probe in script, probe
