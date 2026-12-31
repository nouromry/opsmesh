"""A pytest plugin that makes the real clock useless to the tests: every time.time() call returns
120 s more than the previous one, as on a machine that stalls for two minutes between any two steps.

    python -m pytest -q -p tests.slow_clock

The suite must pass like this (CI runs it). A test that does is not timing-dependent: everything that
checks a token, a dry-run or an approval expiry runs on the test's fake clock (tests/clock.py), never
on how fast this machine is. Only time.time is changed; time.monotonic (timeouts, asyncio) is not.
"""

from __future__ import annotations

import time

STEP_S = 120.0
_real = time.time
_last: list[float | None] = [None]


def _stalling() -> float:
    _last[0] = _real() if _last[0] is None else _last[0] + STEP_S
    return _last[0]


def pytest_configure(config):
    # Before collection, so even `clock=time.time` defaults bound at import get this one.
    time.time = _stalling


def pytest_unconfigure(config):
    time.time = _real
