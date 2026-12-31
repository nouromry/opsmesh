"""What the agents-egress NetworkPolicy cannot know in advance, checked when the cluster starts.

The policy lets agents reach "the internet" on 443: 0.0.0.0/0 minus the non-public ranges. The node
and host IPs only exist at runtime (Docker picks them), so cluster_up.sh asks: does every one of them
fall inside an excepted range? If not, an agent could reach the node (the Kubernetes API, the kubelet)
or the host on 443, and the cluster must not start that way. It also prints the single /32 that the
agents-egress-ollama policy may allow on 11434: the host's address.

Runs in the gateway pod (stdlib only), so this machine needs no Python packages:
    kubectl -n opsmesh exec -i deploy/gateway -c gateway -- \\
        python - "$(kubectl -n opsmesh get networkpolicy agents-egress -o json)" HOST_IP NODE_IP... < scripts/egress_ranges.py
HOST_IP is "-" when the pods cannot resolve the host: the Ollama rule then stays closed.
Prints "<host_ip>/32" (or "-") and exits 0, or prints the problems and exits 1.
"""

from __future__ import annotations

import ipaddress
import json
import sys

POD_CIDR, SERVICE_CIDR = "10.42.0.0/16", "10.43.0.0/16"   # k3s defaults
METADATA_IP = "169.254.169.254"


def internet_rule(policy: dict) -> dict:
    """The egress rule with port 443: an ipBlock of 0.0.0.0/0 with exceptions."""
    (rule,) = [r for r in policy["spec"]["egress"] if any(p.get("port") == 443 for p in r.get("ports", []))]
    (peer,) = rule["to"]
    return peer["ipBlock"]


def excluded(block: dict, address: str) -> bool:
    """True if the 443 rule does NOT let an agent reach this address or network."""
    net = ipaddress.ip_network(address, strict=False)
    if not net.subnet_of(ipaddress.ip_network(block["cidr"])):
        return True
    return any(net.subnet_of(ipaddress.ip_network(e)) for e in block.get("except", []))


def check(policy: dict, host_ip: str, node_ips: list[str]) -> list[str]:
    block = internet_rule(policy)
    problems = []
    if block["cidr"] != "0.0.0.0/0":
        problems.append(f"the 443 rule should start from 0.0.0.0/0, not {block['cidr']}")
    needed = {"pod CIDR": POD_CIDR, "Service CIDR": SERVICE_CIDR, "metadata address": METADATA_IP}
    if host_ip != "-":
        try:
            host = ipaddress.IPv4Address(host_ip)
        except ValueError:
            return problems + [f"the host IP {host_ip!r} is not an IPv4 address"]
        if host.is_global:
            problems.append(f"the host IP {host} is a public address: allowing 11434 there would open it to the internet")
        needed["host"] = host_ip
    if not node_ips:
        problems.append("no node IP found")
    needed |= {f"node {ip}": ip for ip in node_ips}
    for what, address in needed.items():
        if not excluded(block, address):
            problems.append(f"agents could reach the {what} ({address}) on 443: add its range to the except list")
    return problems


def main(argv: list[str]) -> int:
    policy_json, host_ip, *node_ips = argv
    problems = check(json.loads(policy_json), host_ip, node_ips)
    if problems:
        print("\n".join(problems))
        return 1
    print("-" if host_ip == "-" else f"{host_ip}/32")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
