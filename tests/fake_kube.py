"""An in-memory Kubernetes API for tests: just enough of the API server and Deployment controller."""

from __future__ import annotations

import copy
import json
from datetime import UTC, datetime, timedelta
from typing import Any

from mcp_servers.common import ToolInputError

NOW = datetime(2026, 12, 20, 19, 0, tzinfo=UTC)
REVISION = "deployment.kubernetes.io/revision"
CAUSE = "kubernetes.io/change-cause"


def iso(minutes_ago: float) -> str:
    return (NOW - timedelta(minutes=minutes_ago)).isoformat().replace("+00:00", "Z")


def template(service: str, version: str = "v1.0.0", image: str = "opsmesh/shop:1.0.0", extra_env=(),
             configmap: str = "shop-config-42bft88f5c", memory: str = "128Mi") -> dict[str, Any]:
    return {
        "metadata": {"labels": {"app": service}, "annotations": {"prometheus.io/scrape": "true"}},
        "spec": {"containers": [{
            "name": service,
            "image": image,
            "env": [{"name": "SERVICE", "value": service}, {"name": "VERSION", "value": version}, *extra_env],
            "envFrom": [{"configMapRef": {"name": configmap}}],
            "resources": {"requests": {"cpu": "20m", "memory": "64Mi"}, "limits": {"memory": memory}},
        }]},
    }


def _merge(base: Any, patch: Any) -> Any:
    """Strategic merge for the shapes k8s-mcp sends: dicts merge, lists of named items merge by name."""
    if isinstance(base, dict) and isinstance(patch, dict):
        out = dict(base)
        for k, v in patch.items():
            out[k] = _merge(base.get(k), v) if k in base else copy.deepcopy(v)
        return out
    if isinstance(base, list) and isinstance(patch, list) and all(isinstance(x, dict) and "name" in x for x in base + patch):
        if all("value" in x or "valueFrom" in x for x in base + patch) or all("image" in x or "resources" in x for x in patch):
            by_name = {x["name"]: x for x in base}
            for x in patch:
                by_name[x["name"]] = _merge(by_name.get(x["name"], {}), x)
            return list(by_name.values())
    return copy.deepcopy(patch)


def _json_patch(doc: dict[str, Any], ops: list[dict[str, Any]]) -> dict[str, Any]:
    doc = copy.deepcopy(doc)
    for op in ops:
        assert op["op"] in ("add", "replace"), op
        *parents, last = [p.replace("~1", "/").replace("~0", "~") for p in op["path"].strip("/").split("/")]
        node = doc
        for p in parents:
            node = node[p]
        node[last] = copy.deepcopy(op["value"])
    return doc


def _same_template(a: dict[str, Any], b: dict[str, Any]) -> bool:
    def clean(t):
        t = copy.deepcopy(t)
        t.get("metadata", {}).get("labels", {}).pop("pod-template-hash", None)
        return json.dumps(t, sort_keys=True)
    return clean(a) == clean(b)


class FakeKube:
    def __init__(self) -> None:
        self.deployments: dict[str, dict[str, Any]] = {}
        self.replicasets: list[dict[str, Any]] = []
        self.pods: list[dict[str, Any]] = []
        self.events: list[dict[str, Any]] = []
        self.logs: dict[tuple[str, bool], str] = {}
        self.calls: list[tuple] = []
        self._rv = 100

    # ----- building scenarios -----
    @classmethod
    def shop(cls) -> FakeKube:
        kube = cls()
        for service in ("frontend", "checkout", "inventory"):
            kube.add_deployment(service, template(service), minutes_ago=600)
            kube.add_pod(service)
        return kube

    def add_deployment(self, name: str, tmpl: dict[str, Any], minutes_ago: float) -> None:
        self.deployments[name] = {
            "metadata": {"name": name, "namespace": "shop", "resourceVersion": self._next_rv(),
                         "annotations": {REVISION: "0", CAUSE: f"initial deploy of {name} v1.0.0"}},
            "spec": {"replicas": 1, "template": copy.deepcopy(tmpl)},
            "status": {"replicas": 1, "readyReplicas": 1, "availableReplicas": 1, "updatedReplicas": 1},
        }
        self._rollout(name, minutes_ago)

    def rollout(self, name: str, tmpl: dict[str, Any], cause: str, minutes_ago: float) -> None:
        """What `kubectl patch` + the controller do when someone ships a new pod template."""
        d = self.deployments[name]
        d["spec"]["template"] = copy.deepcopy(tmpl)
        d["metadata"]["annotations"][CAUSE] = cause
        d["metadata"]["resourceVersion"] = self._next_rv()
        self._rollout(name, minutes_ago)

    def add_pod(self, service: str, restarts: int = 0, last_reason: str | None = None, waiting: str | None = None,
                version: str = "v1.0.0", minutes_ago: float = 60) -> None:
        status = {"ready": waiting is None, "restartCount": restarts, "state": {}, "lastState": {}}
        if waiting:
            status["state"] = {"waiting": {"reason": waiting}}
        if last_reason:
            status["lastState"] = {"terminated": {"reason": last_reason, "exitCode": 137 if last_reason == "OOMKilled" else 1,
                                                  "finishedAt": iso(1)}}
        self.pods.append({
            "metadata": {"name": f"{service}-{len(self.pods):x}abc", "labels": {"app": service},
                         "creationTimestamp": iso(minutes_ago)},
            "spec": template(service, version)["spec"],
            "status": {"phase": "Running", "startTime": iso(minutes_ago), "containerStatuses": [status]},
        })

    def add_event(self, obj: str, reason: str, message: str, minutes_ago: float, type_: str = "Warning") -> None:
        kind, name = obj.split("/")
        self.events.append({"involvedObject": {"kind": kind, "name": name}, "reason": reason, "message": message,
                            "type": type_, "count": 1, "lastTimestamp": iso(minutes_ago)})

    def _next_rv(self) -> str:
        self._rv += 1
        return str(self._rv)

    def _rollout(self, name: str, minutes_ago: float) -> None:
        d = self.deployments[name]
        owned = [rs for rs in self.replicasets if rs["metadata"]["ownerReferences"][0]["name"] == name]
        revision = max([int(rs["metadata"]["annotations"][REVISION]) for rs in owned], default=0) + 1
        match = next((rs for rs in owned if _same_template(rs["spec"]["template"], d["spec"]["template"])), None)
        if match is None:
            match = {"metadata": {"name": f"{name}-rs{revision}", "creationTimestamp": iso(minutes_ago),
                                  "ownerReferences": [{"kind": "Deployment", "name": name}], "annotations": {}},
                     "spec": {"template": copy.deepcopy(d["spec"]["template"])}, "status": {"replicas": 1}}
            match["spec"]["template"]["metadata"]["labels"]["pod-template-hash"] = f"h{revision}"
            self.replicasets.append(match)
        match["metadata"]["annotations"].update({REVISION: str(revision), CAUSE: d["metadata"]["annotations"][CAUSE]})
        # like the Deployment controller; a reused ReplicaSet keeps its old creationTimestamp
        self.add_event(f"Deployment/{name}", "ScalingReplicaSet",
                       f"Scaled up replica set {match['metadata']['name']} from 0 to 1", minutes_ago, "Normal")
        d["metadata"]["annotations"][REVISION] = str(revision)

    # ----- KubeAPI -----
    async def list_pods(self, namespace):
        self.calls.append(("list_pods", namespace))
        return copy.deepcopy(self.pods)

    async def list_events(self, namespace):
        self.calls.append(("list_events", namespace))
        return copy.deepcopy(self.events)

    async def get_deployment(self, namespace, name):
        self.calls.append(("get_deployment", namespace, name))
        if name not in self.deployments:
            raise ToolInputError("Kubernetes API refused the request: 404 Not Found")
        return copy.deepcopy(self.deployments[name])

    async def list_replicasets(self, namespace):
        self.calls.append(("list_replicasets", namespace))
        return copy.deepcopy(self.replicasets)

    async def read_pod_log(self, namespace, pod, container, tail, previous):
        self.calls.append(("read_pod_log", namespace, pod, tail, previous))
        return self.logs.get((container, previous), "")

    async def patch_deployment(self, namespace, name, patch, patch_type, dry_run):
        self.calls.append(("patch_deployment", namespace, name, patch_type, dry_run))
        current = self.deployments[name]
        new = _merge(current, patch) if patch_type == "strategic" else _json_patch(current, patch)
        if dry_run:
            return copy.deepcopy(new)
        template_changed = not _same_template(current["spec"]["template"], new["spec"]["template"])
        new["metadata"]["resourceVersion"] = self._next_rv()
        self.deployments[name] = new
        if template_changed:
            self._rollout(name, minutes_ago=0)
        return copy.deepcopy(self.deployments[name])

    @property
    def writes(self) -> list[tuple]:
        return [c for c in self.calls if c[0] == "patch_deployment" and c[-1] is False]


def bad_deploy(kube: FakeKube, minutes_ago: float = 2) -> None:
    """Scenario: inventory v1.1.0 shipped with a bug."""
    tmpl = template("inventory", "v1.1.0", "opsmesh/shop:1.1.0", [{"name": "BAD_RELEASE", "value": "true"}])
    kube.rollout("inventory", tmpl, "deploy inventory v1.1.0 (new discount engine)", minutes_ago)
