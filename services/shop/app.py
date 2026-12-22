"""ShopLite - a tiny 3-tier demo shop used as the "victim" system for OpsMesh.

The same image runs as three services, chosen by the SERVICE env var:
    frontend  -> calls checkout
    checkout  -> calls inventory
    inventory -> leaf service

Every service exposes:
    GET  /health          liveness
    GET  /metrics         Prometheus metrics
    GET  /api/...         business endpoint
    POST /chaos           fault injection (latency, errors, memory leak, dependency timeout)
    GET  /chaos           current fault state
"""

from __future__ import annotations

import asyncio
import logging
import os
import random
import sys
import time

import httpx
from fastapi import FastAPI, HTTPException, Request, Response
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest
from pydantic import BaseModel, Field

from loki_handler import LokiHandler

SERVICE = os.getenv("SERVICE", "frontend")
VERSION = os.getenv("VERSION", "v1.0.0")
DOWNSTREAM = os.getenv("DOWNSTREAM", "")  # e.g. http://checkout:8000
LOKI_URL = os.getenv("LOKI_URL", "")  # e.g. http://loki:3100
# A release with a bug: about half of the requests fail (Kubernetes "bad_deploy" scenario).
BAD_RELEASE = os.getenv("BAD_RELEASE", "").lower() == "true"


def _timeout_from_env() -> float:
    """An invalid value stops the service at start-up (Kubernetes "crashloop" scenario)."""
    raw = os.getenv("DOWNSTREAM_TIMEOUT_S", "3")
    try:
        return float(raw)
    except ValueError:
        sys.exit(f"config error: DOWNSTREAM_TIMEOUT_S={raw!r} is not a number of seconds")


DOWNSTREAM_TIMEOUT_S = _timeout_from_env()

# ---------- logging: JSON lines to stdout + Loki ----------
log = logging.getLogger("shop")
log.setLevel(logging.INFO)
_stdout = logging.StreamHandler()
_stdout.setFormatter(logging.Formatter("%(message)s"))
log.addHandler(_stdout)
if LOKI_URL:
    log.addHandler(LokiHandler(LOKI_URL, labels={"service": SERVICE, "version": VERSION}))

# ---------- metrics ----------
REQS = Counter("http_requests_total", "HTTP requests", ["service", "route", "status"])
LAT = Histogram(
    "http_request_duration_seconds",
    "HTTP latency",
    ["service", "route"],
    buckets=(0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2, 5),
)
MEM = Gauge("shop_leaked_bytes", "Bytes held by the simulated memory leak", ["service"])
INFO = Gauge("shop_build_info", "Build info", ["service", "version"])
INFO.labels(SERVICE, VERSION).set(1)


# ---------- chaos state ----------
class Chaos(BaseModel):
    latency_ms: int = Field(0, ge=0, le=10_000, description="extra latency per request")
    error_rate: float = Field(0.0, ge=0.0, le=1.0, description="fraction of requests that 500")
    memory_leak_mb_per_req: float = Field(0.0, ge=0.0, le=5.0)
    error_message: str = Field("internal error", max_length=300)


STATE = Chaos()
_leak: list[bytes] = []
LEAK_CAP_BYTES = 512 * 1024 * 1024  # far above the 100MB alert, but never enough to exhaust the host

app = FastAPI(title=f"shoplite-{SERVICE}")


def jlog(level: int, msg: str, *, stdout_only: bool = False, **fields) -> None:
    import json

    line = json.dumps({"ts": time.time(), "service": SERVICE, "version": VERSION,
                       "level": logging.getLevelName(level).lower(), "msg": msg, **fields})
    if stdout_only:
        print(line, flush=True)  # bypasses the Loki handler
    else:
        log.log(level, line)


@app.middleware("http")
async def observe(request: Request, call_next):
    route = request.url.path
    if route in ("/metrics", "/health", "/chaos"):
        return await call_next(request)
    start = time.perf_counter()
    status = 500
    try:
        resp = await call_next(request)
        status = resp.status_code
        return resp
    finally:
        dur = time.perf_counter() - start
        REQS.labels(SERVICE, route, str(status)).inc()
        LAT.labels(SERVICE, route).observe(dur)
        level = logging.ERROR if status >= 500 else logging.INFO
        jlog(level, "request", route=route, status=status, duration_ms=round(dur * 1000, 1))


async def apply_chaos() -> None:
    if STATE.latency_ms:
        await asyncio.sleep(STATE.latency_ms / 1000 * random.uniform(0.8, 1.2))
    if STATE.memory_leak_mb_per_req and sum(len(b) for b in _leak) < LEAK_CAP_BYTES:
        _leak.append(b"x" * int(STATE.memory_leak_mb_per_req * 1024 * 1024))
        MEM.labels(SERVICE).set(sum(len(b) for b in _leak))
    if STATE.error_rate and random.random() < STATE.error_rate:
        jlog(logging.ERROR, STATE.error_message)  # looks like a real app error: no "injected" hint for agents
        raise HTTPException(status_code=500, detail=STATE.error_message)
    if BAD_RELEASE and random.random() < 0.5:
        jlog(logging.ERROR, "TypeError: unsupported operand type(s) for *: 'NoneType' and 'float' in apply_discount()")
        raise HTTPException(status_code=500, detail="internal error")


async def call_downstream(path: str) -> dict:
    if not DOWNSTREAM:
        return {}
    try:
        async with httpx.AsyncClient(timeout=DOWNSTREAM_TIMEOUT_S) as c:
            r = await c.get(f"{DOWNSTREAM}{path}")
        if r.status_code >= 500:
            jlog(logging.ERROR, "downstream returned error", downstream=DOWNSTREAM, status=r.status_code)
            raise HTTPException(status_code=502, detail="downstream error")
        return r.json()
    except httpx.TimeoutException:
        jlog(logging.ERROR, "downstream timeout", downstream=DOWNSTREAM)
        raise HTTPException(status_code=504, detail="downstream timeout")
    except httpx.HTTPError as e:
        jlog(logging.ERROR, "downstream unreachable", downstream=DOWNSTREAM, error=str(e))
        raise HTTPException(status_code=503, detail="downstream unreachable")


# ---------- business endpoints ----------
@app.get("/api/home")
async def home():
    await apply_chaos()
    cart = await call_downstream("/api/checkout")
    return {"service": SERVICE, "version": VERSION, "cart": cart}


@app.get("/api/checkout")
async def checkout():
    await apply_chaos()
    stock = await call_downstream("/api/stock")
    return {"service": SERVICE, "total": round(random.uniform(10, 200), 2), "stock": stock}


@app.get("/api/stock")
async def stock():
    await apply_chaos()
    return {"service": SERVICE, "items": random.randint(0, 50)}


# ---------- ops endpoints ----------
@app.get("/health")
async def health():
    return {"status": "ok", "service": SERVICE, "version": VERSION}


@app.get("/metrics")
async def metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.get("/chaos")
async def get_chaos():
    return STATE.model_dump()


@app.post("/chaos")
async def set_chaos(new: Chaos):
    global STATE
    STATE = new
    if not new.memory_leak_mb_per_req:
        _leak.clear()
        MEM.labels(SERVICE).set(0)
    # stdout only: in Loki this line would tell the agents which service was sabotaged.
    jlog(logging.WARNING, "chaos updated", stdout_only=True, chaos=new.model_dump())
    return STATE.model_dump()
