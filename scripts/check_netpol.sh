#!/usr/bin/env bash
# Prove on the live cluster that only the gateway reaches the MCP servers and the agents.
#   ./scripts/check_netpol.sh
# From inside the agent pods, direct calls to k8s-mcp and to other agents must fail, and the same
# agents must still reach the gateway. From the gateway pod, k8s-mcp must answer (the control: it
# shows the blocked calls fail because of the NetworkPolicies, not because k8s-mcp is down).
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
echo "All checks hold: only the gateway reaches the MCP servers and the agents."
