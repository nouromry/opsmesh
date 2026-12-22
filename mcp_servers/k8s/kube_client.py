"""The few Kubernetes API calls k8s-mcp needs, behind a small interface so tests can use a fake.

Objects are plain dicts in the API's JSON shape (camelCase), as `kubectl get -o json` shows them.
"""

from __future__ import annotations

import asyncio
import os
from typing import Any, Literal, Protocol

from mcp_servers.common import ToolInputError

PatchType = Literal["strategic", "json"]
CONTENT_TYPES = {"strategic": "application/strategic-merge-patch+json", "json": "application/json-patch+json"}


class KubeAPI(Protocol):
    async def list_pods(self, namespace: str) -> list[dict[str, Any]]: ...
    async def list_events(self, namespace: str) -> list[dict[str, Any]]: ...
    async def get_deployment(self, namespace: str, name: str) -> dict[str, Any]: ...
    async def list_replicasets(self, namespace: str) -> list[dict[str, Any]]: ...
    async def read_pod_log(self, namespace: str, pod: str, container: str, tail: int, previous: bool) -> str: ...
    async def patch_deployment(
        self, namespace: str, name: str, patch: Any, patch_type: PatchType, dry_run: bool
    ) -> dict[str, Any]: ...


class KubeClient:
    """The official client. In a pod it uses the ServiceAccount; elsewhere the k3d kubeconfig context."""

    def __init__(self) -> None:
        from kubernetes import client, config

        try:
            config.load_incluster_config()
        except config.ConfigException:
            config.load_kube_config(context=os.getenv("KUBE_CONTEXT", "k3d-opsmesh"))
        self._api = client.ApiClient()
        self._core = client.CoreV1Api(self._api)
        self._apps = client.AppsV1Api(self._api)

    async def _call(self, fn: Any, *args: Any, **kwargs: Any) -> Any:
        from kubernetes.client.exceptions import ApiException

        try:
            result = await asyncio.to_thread(fn, *args, **kwargs)
        except ApiException as e:
            # Keep the status and reason only; the body can be long and echo request data.
            raise ToolInputError(f"Kubernetes API refused the request: {e.status} {e.reason}") from e
        return result if isinstance(result, str) else self._api.sanitize_for_serialization(result)

    async def list_pods(self, namespace: str) -> list[dict[str, Any]]:
        return (await self._call(self._core.list_namespaced_pod, namespace))["items"]

    async def list_events(self, namespace: str) -> list[dict[str, Any]]:
        return (await self._call(self._core.list_namespaced_event, namespace))["items"]

    async def get_deployment(self, namespace: str, name: str) -> dict[str, Any]:
        return await self._call(self._apps.read_namespaced_deployment, name, namespace)

    async def list_replicasets(self, namespace: str) -> list[dict[str, Any]]:
        return (await self._call(self._apps.list_namespaced_replica_set, namespace))["items"]

    async def read_pod_log(self, namespace: str, pod: str, container: str, tail: int, previous: bool) -> str:
        return await self._call(self._core.read_namespaced_pod_log, pod, namespace, container=container,
                                tail_lines=tail, previous=previous, limit_bytes=256_000)

    async def patch_deployment(
        self, namespace: str, name: str, patch: Any, patch_type: PatchType, dry_run: bool
    ) -> dict[str, Any]:
        kwargs: dict[str, Any] = {"_content_type": CONTENT_TYPES[patch_type], "field_manager": "opsmesh-k8s-mcp"}
        if dry_run:
            kwargs["dry_run"] = "All"  # validated and admitted by the API server, but never stored
        return await self._call(self._apps.patch_namespaced_deployment, name, namespace, patch, **kwargs)
