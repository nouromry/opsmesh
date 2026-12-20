"""Errors whose message is safe to show to another agent or to the user.

Anything else raised inside an agent is logged locally and reported as a generic failure, because
provider and HTTP exceptions can contain URLs, keys or attacker-controlled text.
"""

from __future__ import annotations

RATE_LIMITED = "rate_limited"
LLM_FAILED = "llm_failed"
BAD_REQUEST = "bad_request"
TOOLS_UNAVAILABLE = "tools_unavailable"
AGENT_UNAVAILABLE = "agent_unavailable"
INTERNAL = "internal"


class AgentError(Exception):
    def __init__(self, code: str, message: str, llm_calls: int = 0):
        super().__init__(message)
        self.code = code
        self.message = message
        self.llm_calls = llm_calls  # spent before the failure, so quota use is never hidden
