"""One fake wall clock for the tests, shared by everything a test builds: the gateway, the tokens it
checks (human, viewer, relay, agent assertions), the agents' token source and k8s-mcp's confirm tokens.

It starts at a fixed time and moves only when a test calls advance(), so no test depends on how fast
the machine runs: a stall between two steps cannot expire a token or an approval. conftest.py gives
every test a fresh one (the `clock` fixture); helpers read CLOCK when they are called.
"""

from __future__ import annotations

START = 1_800_000_000.0   # 2027-01-15, a fixed point: nothing in a test reads the real time


class Clock:
    def __init__(self, start: float = START):
        self.t = start

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


CLOCK = Clock()


def now() -> float:
    """The current test's fake time."""
    return CLOCK()
