#!/usr/bin/env bash
# Create the local k3d cluster "opsmesh" (one node) and deploy everything in k8s/.
#   ./scripts/cluster_up.sh
#   PAUSE_CONTAINERS="mysql-db" ./scripts/cluster_up.sh   # stop other containers to free memory;
#                                                        # cluster_down.sh starts them again
#   OPSMESH_HUMAN=alice ./scripts/cluster_up.sh           # name of the approver key (default operator)
# Needs: docker, k3d, kubectl (looked up in $PATH and ~/bin). Expected memory use: about 1.9 GB.
# Keys (.keys/, ignored by git) are made once and reused; they go into the cluster as Secrets.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/bin:$PATH"

CLUSTER=opsmesh
K3S_IMAGE=${K3S_IMAGE:-rancher/k3s:v1.37.4-k3s1}   # keep in step with the kubectl version
SHOP_IMAGE=opsmesh/shop:1.0.0
# Built here and imported into the node. Public images (Prometheus, Loki, Grafana, Jaeger,
# kube-state-metrics; pinned in k8s/) are pulled by the node itself.
GATEWAY_IMAGE=opsmesh/gateway:0.5.0
IMAGES=("$SHOP_IMAGE" opsmesh/shop:1.1.0 opsmesh/loadgen:1.0.0 opsmesh/mcp:0.5.0 opsmesh/agents:0.5.0 "$GATEWAY_IMAGE"
        opsmesh/approvals-bot:0.5.0)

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

# Build first, while the cluster is not running yet: building next to a running cluster left
# under 500 MB free on the 16 GB development machine.
echo "building images"
docker build -q -t "$SHOP_IMAGE" services/shop >/dev/null
docker tag "$SHOP_IMAGE" opsmesh/shop:1.1.0   # same code; the "bad_deploy" scenario enables its bug by env
docker build -q -t opsmesh/loadgen:1.0.0 loadgen >/dev/null
docker build -q -t opsmesh/mcp:0.5.0 -f mcp_servers/Dockerfile . >/dev/null
docker build -q -t opsmesh/agents:0.5.0 -f agents/Dockerfile . >/dev/null
docker build -q -t "$GATEWAY_IMAGE" -f gateway/Dockerfile . >/dev/null
docker build -q -t opsmesh/approvals-bot:0.5.0 -f approvals_bot/Dockerfile . >/dev/null

if k3d cluster get "$CLUSTER" >/dev/null 2>&1 \
   && ! docker inspect -f '{{json .HostConfig.PortBindings}}' "k3d-$CLUSTER-server-0" 2>/dev/null | grep -q 30830; then
  echo "The cluster was made before Phase 4 (no gateway port). Run ./scripts/cluster_down.sh first."
  exit 1
fi
if k3d cluster get "$CLUSTER" >/dev/null 2>&1 \
   && ! docker inspect -f '{{json .HostConfig.PortBindings}}' "k3d-$CLUSTER-server-0" 2>/dev/null | grep -q 31686; then
  echo "The cluster was made before Phase 5 (no Jaeger port). Run ./scripts/cluster_down.sh first."
  exit 1
fi
if ! k3d cluster get "$CLUSTER" >/dev/null 2>&1; then
  # One server node, no load balancer container, no ingress or metrics-server. local-storage stays:
  # the gateway's decision log needs a volume that outlives its pod.
  # Only the gateway, Prometheus, Grafana and the Jaeger UI are reachable, and only from this machine.
  k3d cluster create "$CLUSTER" --image "$K3S_IMAGE" --servers 1 --agents 0 --no-lb --wait \
    --kubeconfig-update-default --kubeconfig-switch-context=false \
    --k3s-arg "--disable=traefik,servicelb,metrics-server@server:0" \
    -p "127.0.0.1:8300:30830@server:0:direct" -p "127.0.0.1:9090:30090@server:0:direct" \
    -p "127.0.0.1:3000:30300@server:0:direct" -p "127.0.0.1:16686:31686@server:0:direct" \
    -p "127.0.0.1:4318:31318@server:0:direct"
fi

# Keys: made inside the gateway image, so the host needs no Python packages. Existing keys are kept.
mkdir -p .keys
host_dir=$(pwd -W 2>/dev/null || pwd)   # Git Bash on Windows: C:/... for docker
MSYS_NO_PATHCONV=1 docker run --rm --user "$(id -u):$(id -g)" -v "$host_dir/.keys:/keys" "$GATEWAY_IMAGE" \
  python scripts/keys.py --dir /keys --human "${OPSMESH_HUMAN:-operator}"
echo "importing images into the cluster (no registry needed)"
# One at a time, and checked: k3d can report success for an image that did not arrive.
for img in "${IMAGES[@]}"; do
  ref="docker.io/$img"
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
# Each pod gets only the keys it needs: the gateway the public keys and its issuer key, the
# read-only agents' pod their three keys, the remediation pod its own key only.
secret() { kubectl -n opsmesh create secret generic "$@" --dry-run=client -o yaml | kubectl apply -f - >/dev/null; }
secret gateway-keys --from-file=.keys/gateway
secret agent-keys-readonly $(for a in incident-commander metrics-agent logs-agent; do echo "--from-file=.keys/agents/$a/$a.pem"; done)
secret agent-key-remediation --from-file=.keys/agents/remediation-agent/remediation-agent.pem
secret relay-key-approvals-bot --from-file=.keys/relays/approvals-bot/approvals-bot.pem   # the bot's own key only
# Slack tokens: from .env.slack (never .env, which every agent reads), into the bot's pod only.
if [ -f .env.slack ]; then
  secret slack-tokens --from-env-file=.env.slack
fi
kubectl -n opsmesh create configmap opa-policies --from-file=policies/gateway.rego --from-file=policies/data.json \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null
# The Slack approver allow-list belongs to the gateway (the bot never sees it). No file: nobody may approve from Slack.
if [ -f config/approvers.json ]; then
  kubectl -n opsmesh create configmap approvers --from-file=approvers.json=config/approvers.json \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null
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
# Agent egress: the node and host IPs must sit inside the ranges agents may not reach on 443, and
# Ollama's port opens on the host's address only (scripts/egress_ranges.py, run in the gateway pod).
gw_exec() { kubectl -n opsmesh exec -i deploy/gateway -c gateway -- "$@"; }
host_ip=$(gw_exec python -c "import socket; print(socket.gethostbyname('host.docker.internal'))" 2>/dev/null | tr -d '\r')
node_ips=$(kubectl get nodes -o jsonpath='{range .items[*]}{.status.addresses[?(@.type=="InternalIP")].address}{" "}{end}')
if ! ollama=$(gw_exec python - "$(kubectl -n opsmesh get networkpolicy agents-egress -o json)" "${host_ip:--}" $node_ips \
              < scripts/egress_ranges.py | tr -d '\r'); then
  echo "Agent egress check failed, the cluster is not safe to use:"; echo "$ollama"; exit 1
fi
if [ "$ollama" = "-" ]; then
  echo "Agent egress: internet on 443 only. host.docker.internal did not resolve: Ollama stays closed."
else
  kubectl -n opsmesh patch networkpolicy agents-egress-ollama --type=merge \
    --patch "{\"spec\":{\"egress\":[{\"to\":[{\"ipBlock\":{\"cidr\":\"$ollama\"}}],\"ports\":[{\"port\":11434}]}]}}" >/dev/null
  echo "Agent egress: internet on 443 only (nodes $node_ips and host $host_ip excluded); Ollama on $ollama port 11434 only."
fi
if [ -f .env.slack ]; then
  kubectl -n opsmesh scale deploy/approvals-bot --replicas=1 >/dev/null
  kubectl -n opsmesh rollout status deploy/approvals-bot --timeout=120s
else
  echo "No .env.slack: the Slack approvals bot stays off (approve with scripts/approve.py)."
fi
echo
# The policy is read when OPA starts: restart the pod so a changed policy takes effect.
kubectl -n opsmesh rollout restart deploy/gateway >/dev/null && kubectl -n opsmesh rollout status deploy/gateway --timeout=120s
echo
echo "Cluster ready. Gateway http://localhost:8300  Prometheus http://localhost:9090  Grafana http://localhost:3000"
echo "Traces (Jaeger) http://localhost:16686   For investigate.py: export OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318"
echo "Your approver key: .keys/humans/${OPSMESH_HUMAN:-operator}.pem (scripts/approve.py, scripts/investigate.py)"
