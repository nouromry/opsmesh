import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

import httpx
import pytest

POLICIES = Path(__file__).resolve().parents[1] / "policies"


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    """A fresh fake clock for every test (tests/clock.py); the test kit reads it when it builds things."""
    from tests import clock as fake

    c = fake.Clock()
    monkeypatch.setattr(fake, "CLOCK", c)
    return c


def opa_binary() -> str | None:
    return os.getenv("OPA_BIN") or shutil.which("opa")


@pytest.fixture(scope="session")
def opa_url():
    """A real OPA server with policies/ loaded, on a free localhost port. Tests marked @opa use it."""
    binary = opa_binary()
    if binary is None:
        pytest.skip("opa is not installed (scripts/get_opa.sh)")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc = subprocess.Popen(
        [binary, "run", "--server", f"--addr=127.0.0.1:{port}", "--log-level=error", "--ignore=*_test.rego",
         str(POLICIES)],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                if httpx.get(f"{url}/health", timeout=1).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            if proc.poll() is not None:
                pytest.fail(f"opa exited: {proc.stderr.read().decode(errors='replace')}")
            time.sleep(0.1)
        else:
            pytest.fail("opa did not start")
        yield url
    finally:
        proc.terminate()
        proc.wait(timeout=10)
