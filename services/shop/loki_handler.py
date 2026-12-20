"""Minimal logging handler that batches log lines and pushes them to Loki's HTTP API.

Avoids needing Promtail/Alloy plus a Docker socket mount for the demo.
"""

from __future__ import annotations

import logging
import queue
import threading
import time

import httpx


class LokiHandler(logging.Handler):
    def __init__(self, url: str, labels: dict[str, str], flush_every: float = 1.0, max_batch: int = 200):
        super().__init__()
        self.push_url = url.rstrip("/") + "/loki/api/v1/push"
        self.labels = labels
        self.flush_every = flush_every
        self.max_batch = max_batch
        self.q: queue.Queue[tuple[str, str]] = queue.Queue(maxsize=10_000)
        threading.Thread(target=self._worker, daemon=True).start()

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self.q.put_nowait((str(time.time_ns()), self.format(record)))
        except queue.Full:
            pass  # never block the app because of logging

    def _worker(self) -> None:
        client = httpx.Client(timeout=3.0)
        while True:
            time.sleep(self.flush_every)
            batch = []
            while not self.q.empty() and len(batch) < self.max_batch:
                batch.append(list(self.q.get_nowait()))
            if not batch:
                continue
            payload = {"streams": [{"stream": self.labels, "values": batch}]}
            try:
                client.post(self.push_url, json=payload)
            except httpx.HTTPError:
                pass  # Loki down: drop the batch, the app keeps running
