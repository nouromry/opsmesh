#!/usr/bin/env bash
# Prove on the live cluster that k8s-mcp's ServiceAccount can do what its tools need and nothing else.
#   ./scripts/check_rbac.sh        (exit code 1 if any permission is wrong)
set -uo pipefail
export PATH="$HOME/bin:$PATH"
SA=system:serviceaccount:opsmesh:k8s-mcp
fail=0

check() {  # expected verb resource namespace
  local got
  got=$(kubectl --context "${KUBE_CONTEXT:-k3d-opsmesh}" auth can-i "$2" "$3" ${4:+-n "$4"} --as "$SA" 2>/dev/null)
  [ "$got" = "$1" ] && mark=ok || { mark=WRONG; fail=1; }
  printf '%-6s %-4s %-17s %-12s %s\n' "$mark" "$got" "$2" "$3" "${4:-(cluster)}"
}

echo "status can  verb              resource     namespace"
check yes list  pods        shop
check yes get   pods/log    shop
check yes patch deployments shop
check yes list  replicasets shop
check no  delete           pods        shop
check no  delete           deployments shop
check no  deletecollection pods        shop
check no  create           deployments shop
check no  create           pods/exec   shop
check no  get              secrets     shop
check no  patch            deployments kube-system
check no  patch            deployments opsmesh
check no  get              secrets     opsmesh
check no  list             nodes
check no  list             namespaces
exit $fail
