#!/usr/bin/env bash
# Create the local k3d cluster "opsmesh" (one node) and deploy everything in k8s/.
#   ./scripts/cluster_up.sh
#   PAUSE_CONTAINERS="mysql-db" ./scripts/cluster_up.sh   # stop other containers to free memory;
#                                                        # cluster_down.sh starts them again
# Needs: docker, k3d, kubectl (looked up in $PATH and ~/bin). Expected memory use: about 1.6 GB.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/bin:$PATH"

CLUSTER=opsmesh
K3S_IMAGE=${K3S_IMAGE:-rancher/k3s:v1.37.4-k3s1}   # keep in step with the kubectl version
SHOP_IMAGE=opsmesh/shop:1.0.0
IMAGES=("$SHOP_IMAGE" opsmesh/shop:1.1.0 opsmesh/loadgen:1.0.0 opsmesh/mcp:0.3.0 opsmesh/agents:0.3.0
        prom/prometheus:v3.1.0 grafana/loki:3.3.2 grafana/grafana:11.4.0
        registry.k8s.io/kube-state-metrics/kube-state-metrics:v2.21.0)

# Every kubectl call names the context, so the user's current kubectl context is never changed.
kubectl() { command kubectl --context "k3d-$CLUSTER" "$@"; }

for tool in docker k3d kubectl; do
  command -v "$tool" >/dev/null || { echo "missing: $tool (see README, Phase 3)"; exit 1; }
done
if docker compose ps -q 2>/dev/null | grep -q .; then
  echo "The docker-compose stack is running. Stop it first (docker compose down): both need the same ports."
  exit 1
fi

# Free memory by stopping containers the user named. Only stopped, never removed.
for c in ${PAUSE_CONTAINERS:-}; do
  if [ "$(docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null)" = "true" ]; then
    docker stop "$c" >/dev/null && echo "$c" >> .cluster-paused && echo "stopped $c (cluster_down.sh starts it again)"
  fi
done

if ! k3d cluster get "$CLUSTER" >/dev/null 2>&1; then
  # One server node, no load balancer container, no ingress/metrics-server/storage add-ons.
  # Only the commander, Prometheus and Grafana are reachable, and only from this machine.
  k3d cluster create "$CLUSTER" --image "$K3S_IMAGE" --servers 1 --agents 0 --no-lb --wait \
    --kubeconfig-update-default --kubeconfig-switch-context=false \
    --k3s-arg "--disable=traefik,servicelb,metrics-server,local-storage@server:0" \
    -p "127.0.0.1:8201:30201@server:0:direct" -p "127.0.0.1:9090:30090@server:0:direct" \
    -p "127.0.0.1:3000:30300@server:0:direct"
fi

echo "building images"
docker build -q -t "$SHOP_IMAGE" services/shop >/dev/null
docker tag "$SHOP_IMAGE" opsmesh/shop:1.1.0   # same code; the "bad_deploy" scenario enables its bug by env
docker build -q -t opsmesh/loadgen:1.0.0 loadgen >/dev/null
docker build -q -t opsmesh/mcp:0.3.0 -f mcp_servers/Dockerfile . >/dev/null
docker build -q -t opsmesh/agents:0.3.0 -f agents/Dockerfile . >/dev/null
for img in "${IMAGES[@]}"; do
  docker image inspect "$img" >/dev/null 2>&1 || docker pull -q "$img" >/dev/null
done
echo "importing images into the cluster (no registry needed)"
# One at a time: a single large tarball of all images can fail while k3d still exits 0.
for img in "${IMAGES[@]}"; do
  ref="$img"; [[ "$ref" == */*/* ]] || ref="docker.io/$ref"
  k3d image import -c "$CLUSTER" "$img" >/dev/null 2>&1 || true
  docker exec "k3d-$CLUSTER-server-0" crictl inspecti "$ref" >/dev/null 2>&1 \
    || { echo "could not import $img into the cluster"; exit 1; }
done

kubectl apply -f k8s/namespaces.yaml >/dev/null
# Secrets are created here, never stored in the repo.
if ! kubectl -n opsmesh get secret k8s-mcp-confirm-key >/dev/null 2>&1; then
  kubectl -n opsmesh create secret generic k8s-mcp-confirm-key \
    --from-literal=key="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')" >/dev/null
fi
if [ -f .env ]; then
  kubectl -n opsmesh create secret generic llm-env --from-env-file=.env --dry-run=client -o yaml | kubectl apply -f - >/dev/null
else
  kubectl -n opsmesh get secret llm-env >/dev/null 2>&1 || kubectl -n opsmesh create secret generic llm-env >/dev/null
fi

kubectl apply -k k8s
for ns in shop observability opsmesh; do
  for d in $(kubectl -n "$ns" get deploy -o name); do kubectl -n "$ns" rollout status "$d" --timeout=180s; done
done
echo
echo "Cluster ready. Prometheus http://localhost:9090  Grafana http://localhost:3000  commander http://localhost:8201"
