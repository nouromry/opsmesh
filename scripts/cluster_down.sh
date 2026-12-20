#!/usr/bin/env bash
# Delete the k3d cluster and start again any containers cluster_up.sh stopped.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/bin:$PATH"

k3d cluster delete opsmesh
if [ -f .cluster-paused ]; then
  for c in $(sort -u .cluster-paused); do docker start "$c" >/dev/null && echo "started $c again"; done
  rm .cluster-paused
fi
