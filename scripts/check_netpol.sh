#!/usr/bin/env bash
# Prove on the live cluster that only the gateway reaches the MCP servers and the agents.
#   ./scripts/check_netpol.sh
# From inside both agent pods, every path to an MCP server must fail: its Service name and every
# pod IP, on every port, and the detours (another agent, Jaeger's query API, Loki, Prometheus). The
# same agents must still reach the gateway and Jaeger's OTLP port. Controls from the gateway and an
# MCP server show the blocked calls fail because of the NetworkPolicies, not because a target is down.
# Exit code 0 only if every check holds.
set -uo pipefail
export PATH="$HOME/bin:$PATH"
kubectl() { command kubectl --context k3d-opsmesh "$@"; }

probe() {  # probe <deployment> <container> <url>: prints REACHED <status> or BLOCKED <why>
  kubectl -n opsmesh exec "deploy/$1" -c "$2" -- python -c "
import httpx, sys
try:
    r = httpx.post(sys.argv[1], json={}, timeout=5)
    print('REACHED', r.status_code)
except httpx.HTTPError as e:
    print('BLOCKED', type(e).__name__)
" "$3" 2>&1 | tail -n 1
}

failures=0
expect() {  # expect <REACHED|BLOCKED> <description> <deployment> <container> <url>
  local want=$1 what=$2 got
  got=$(probe "$3" "$4" "$5")
  if [ "${got%% *}" = "$want" ]; then
    printf 'ok    %-60s %s\n' "$what" "$got"
  else
    printf 'FAIL  %-60s %s (wanted %s)\n' "$what" "$got" "$want"
    failures=$((failures + 1))
  fi
}

pod_ips() {  # pod_ips <namespace> <app label>
  kubectl -n "$1" get pods -l "app=$2" -o jsonpath='{range .items[*]}{.status.podIP}{" "}{end}'
}

AGENTS=("remediation-agent agent" "agents-readonly agents")
MCP=("metrics-mcp 8101" "logs-mcp 8102" "k8s-mcp 8103" "k8s-mcp 8104")
for a in "${AGENTS[@]}"; do
  set -- $a; dep=$1 ctr=$2
  for m in "${MCP[@]}"; do
    set -- $m; app=$1 port=$2
    expect BLOCKED "$dep -> $app:$port by Service name" "$dep" "$ctr" "http://$app.opsmesh:$port/mcp"
    for ip in $(pod_ips opsmesh "$app"); do
      expect BLOCKED "$dep -> $app:$port by pod IP $ip" "$dep" "$ctr" "http://$ip:$port/mcp"
    done
  done
  # Detours: nothing else an agent can reach may lead on to a tool or to the data behind it.
  expect BLOCKED "$dep -> Jaeger query API (16686)" "$dep" "$ctr" http://jaeger.observability:16686/api/traces
  for ip in $(pod_ips observability jaeger); do
    expect BLOCKED "$dep -> Jaeger query API by pod IP $ip" "$dep" "$ctr" "http://$ip:16686/api/traces"
  done
  expect BLOCKED "$dep -> Loki, directly" "$dep" "$ctr" http://loki.observability:3100/loki/api/v1/push
  expect BLOCKED "$dep -> Prometheus, directly" "$dep" "$ctr" http://prometheus.observability:9090/api/v1/query
  expect REACHED "$dep -> Jaeger OTLP (4318): spans only" "$dep" "$ctr" http://jaeger.observability:4318/v1/traces
done
for ip in $(pod_ips opsmesh agents-readonly); do
  for port in 8201 8202 8203; do
    expect BLOCKED "remediation-agent -> commander/specialist pod IP $ip:$port" remediation-agent agent "http://$ip:$port/"
  done
done
for ip in $(pod_ips opsmesh remediation-agent); do
  expect BLOCKED "metrics/logs/commander pod -> remediation-agent pod IP $ip:8204" agents-readonly agents "http://$ip:8204/"
done
expect REACHED "gateway -> Jaeger OTLP (control)" gateway gateway http://jaeger.observability:4318/v1/traces
expect REACHED "metrics-mcp -> Jaeger OTLP (control)" metrics-mcp metrics-mcp http://jaeger.observability:4318/v1/traces
expect REACHED "gateway -> metrics-mcp (control)" gateway gateway http://metrics-mcp:8101/mcp
expect REACHED "gateway -> logs-mcp (control)" gateway gateway http://logs-mcp:8102/mcp
expect REACHED "gateway -> k8s-mcp read port (control)" gateway gateway http://k8s-mcp:8103/mcp
expect BLOCKED "remediation-agent -> k8s-mcp write port, directly" remediation-agent agent http://k8s-mcp:8104/mcp
expect BLOCKED "remediation-agent -> k8s-mcp read port, directly" remediation-agent agent http://k8s-mcp:8103/mcp
expect BLOCKED "metrics/logs/commander pod -> k8s-mcp write port, directly" agents-readonly agents http://k8s-mcp:8104/mcp
expect BLOCKED "metrics/logs/commander pod -> metrics-mcp, directly" agents-readonly agents http://metrics-mcp:8101/mcp
expect BLOCKED "metrics/logs/commander pod -> remediation-agent, directly" agents-readonly agents http://remediation-agent:8204/
expect BLOCKED "remediation-agent -> incident-commander, directly" remediation-agent agent http://incident-commander:8201/
expect REACHED "remediation-agent -> gateway" remediation-agent agent http://gateway:8300/mcp/k8s
expect REACHED "metrics/logs/commander pod -> gateway" agents-readonly agents http://gateway:8300/mcp/metrics
expect REACHED "gateway -> k8s-mcp write port (control)" gateway gateway http://k8s-mcp:8104/mcp
expect REACHED "gateway -> remediation-agent (control)" gateway gateway http://remediation-agent:8204/

if [ "$failures" -gt 0 ]; then
  echo "$failures check(s) failed"
  exit 1
fi
echo "All checks hold: only the gateway reaches the MCP servers and the agents; agents send spans but cannot read traces."
