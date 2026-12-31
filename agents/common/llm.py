"""LLM access: one small interface, a LiteLLM implementation and a scripted fake for tests.

The model is chosen by LLM_MODEL. Keys come from the environment only (GEMINI_API_KEY,
ANTHROPIC_API_KEY, OPENAI_API_KEY); Ollama needs no key, just OLLAMA_API_BASE.
"""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol, TypeVar

from pydantic import BaseModel, ValidationError

from agents.common import telemetry
from agents.common.errors import LLM_FAILED, RATE_LIMITED, AgentError

DEFAULT_MODEL = "gemini/gemini-3.8-flash"

M = TypeVar("M", bound=BaseModel)


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: str  # raw JSON as the model wrote it; may be invalid


@dataclass
class LLMReply:
    text: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    tokens: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    # Assistant message to send back on the next turn. Kept exactly as the provider returned it:
    # Gemini 3 rejects the next turn if its thought signatures are missing.
    message: dict[str, Any] = field(default_factory=dict)


class LLM(Protocol):
    model: str

    async def complete(
        self, messages: list[dict], tools: list[dict] | None = None, json_mode: bool = False
    ) -> LLMReply: ...


class LiteLLMClient:
    def __init__(self, model: str | None = None, timeout_s: float | None = None):
        self.model = model or os.getenv("LLM_MODEL") or DEFAULT_MODEL
        self.timeout_s = timeout_s or float(os.getenv("LLM_TIMEOUT_S", "60"))

    def _request(self, messages: list[dict], tools: list[dict] | None, json_mode: bool) -> dict[str, Any]:
        req: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "timeout": self.timeout_s,
            # Never retry: a free-tier quota is a few requests a day and retries would burn it.
            "num_retries": 0,
            "max_retries": 0,
            "drop_params": True,
        }
        if self.model.startswith("ollama"):
            # LiteLLM's "ollama/" route has no native tool calling; "ollama_chat/" does.
            req["model"] = "ollama_chat/" + self.model.split("/", 1)[-1]
            # Ollama's small default context silently cuts off tool results.
            req["num_ctx"] = int(os.getenv("OLLAMA_NUM_CTX", "8192"))
            req["temperature"] = 0
        if tools:
            req["tools"] = tools
        if json_mode:
            req["response_format"] = {"type": "json_object"}
        return req

    async def complete(
        self, messages: list[dict], tools: list[dict] | None = None, json_mode: bool = False
    ) -> LLMReply:
        # Imported here because it takes seconds; tests using FakeLLM never pay for it.
        os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")  # no download at import
        import litellm

        litellm.telemetry = False
        litellm.suppress_debug_info = True
        try:
            async with asyncio.timeout(self.timeout_s + 5):
                resp = await litellm.acompletion(**self._request(messages, tools, json_mode))
        except Exception as e:
            raise _friendly(e, self.model) from e

        msg = resp.choices[0].message
        usage = getattr(resp, "usage", None)
        return LLMReply(
            text=msg.content or "",
            tool_calls=[
                ToolCall(id=c.id, name=c.function.name or "", arguments=c.function.arguments or "{}")
                for c in (msg.tool_calls or [])
            ],
            tokens=getattr(usage, "total_tokens", 0) or 0,
            input_tokens=getattr(usage, "prompt_tokens", 0) or 0,
            output_tokens=getattr(usage, "completion_tokens", 0) or 0,
            message=msg.model_dump(exclude_none=True),
        )


def _friendly(e: Exception, model: str) -> AgentError:
    """Map provider errors to fixed messages. Raw provider text is never forwarded (may hold keys)."""
    name, status = type(e).__name__, getattr(e, "status_code", None)
    if status == 429 or "RateLimit" in name:
        return AgentError(
            RATE_LIMITED,
            f"LLM rate limit or daily quota reached for {model}. Not retrying. Wait for the quota to "
            "reset, or set LLM_MODEL to another model (for example ollama/qwen2.5:7b).",
        )
    if status in (401, 403):
        return AgentError(LLM_FAILED, f"The provider rejected the credentials for {model}. Check the API key in .env.")
    if status == 404:
        return AgentError(LLM_FAILED, f"Model {model} was not found. Check LLM_MODEL (for Ollama, run `ollama pull`).")
    if isinstance(e, TimeoutError) or "Timeout" in name:
        return AgentError(LLM_FAILED, f"{model} did not answer in time. Raise LLM_TIMEOUT_S for slow local models.")
    return AgentError(LLM_FAILED, f"The call to {model} failed ({name}).")


class MeteredLLM:
    """Wraps an LLM for one request and counts calls and tokens, including calls that fail.
    Each call is one span: model, token counts and latency; the prompt only with OTEL_CAPTURE_PROMPTS."""

    def __init__(self, inner: LLM):
        self.inner = inner
        self.model = inner.model
        self.calls = 0
        self.tokens = 0

    async def complete(
        self, messages: list[dict], tools: list[dict] | None = None, json_mode: bool = False
    ) -> LLMReply:
        self.calls += 1
        with telemetry.span(f"llm {self.model}", kind=telemetry.SpanKind.CLIENT, llm_call=self.calls) as s:
            s.set_attribute("gen_ai.operation.name", "chat")
            s.set_attribute("gen_ai.request.model", self.model)
            reply = await self.inner.complete(messages, tools, json_mode)
            telemetry.record_llm(s, self.model, reply, messages)
        self.tokens += reply.tokens
        return reply


# ---------- structured answers ----------

def parse_json(text: str, schema: type[M]) -> M:
    """Parse a model answer, tolerating code fences and text around the JSON object."""
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        raise ValueError("no JSON object in the answer")
    return schema.model_validate(json.loads(text[start : end + 1]))


def schema_prompt(schema: type[BaseModel]) -> str:
    return "Answer with one JSON object and nothing else. JSON schema:\n" + json.dumps(schema.model_json_schema())


async def ask_json(llm: LLM, system: str, user: str, schema: type[M], repair: bool = True) -> M:
    """Ask for an answer matching `schema`, with at most one repair attempt."""
    messages = [
        {"role": "system", "content": f"{system}\n\n{schema_prompt(schema)}"},
        {"role": "user", "content": user},
    ]
    reply = await llm.complete(messages, json_mode=True)
    try:
        return parse_json(reply.text, schema)
    except (ValueError, ValidationError) as e:
        if not repair:
            raise AgentError(LLM_FAILED, f"{llm.model} did not return a valid {schema.__name__}.") from e
        messages += [
            {"role": "assistant", "content": reply.text or "(empty)"},
            {"role": "user", "content": f"That was not valid: {str(e)[:500]}\nSend only the corrected JSON object."},
        ]
    reply = await llm.complete(messages, json_mode=True)
    try:
        return parse_json(reply.text, schema)
    except (ValueError, ValidationError) as e:
        raise AgentError(LLM_FAILED, f"{llm.model} did not return a valid {schema.__name__}.") from e


# ---------- test double ----------

Step = LLMReply | Exception | Callable[[list[dict], list[dict] | None], LLMReply]


class FakeLLM:
    """Plays back scripted replies. A step may be a reply, an exception to raise, or a function."""

    def __init__(self, steps: Sequence[Step], model: str = "fake/scripted"):
        self.model = model
        self.steps = list(steps)
        self.requests: list[dict[str, Any]] = []

    async def complete(
        self, messages: list[dict], tools: list[dict] | None = None, json_mode: bool = False
    ) -> LLMReply:
        self.requests.append({"messages": [dict(m) for m in messages], "tools": tools, "json_mode": json_mode})
        if not self.steps:
            raise AssertionError("FakeLLM ran out of scripted replies")
        step = self.steps.pop(0)
        if isinstance(step, Exception):
            raise step
        return step(messages, tools) if callable(step) else step


def say(content: str | dict | BaseModel, tokens: int = 10) -> LLMReply:
    """Scripted final answer."""
    if isinstance(content, BaseModel):
        content = content.model_dump()
    text = content if isinstance(content, str) else json.dumps(content)
    return LLMReply(text=text, tokens=tokens, message={"role": "assistant", "content": text})


def use_tools(*calls: tuple[str, dict], tokens: int = 10) -> LLMReply:
    """Scripted turn that requests one or more tool calls."""
    tcs = [ToolCall(id=f"call_{i}", name=n, arguments=json.dumps(a)) for i, (n, a) in enumerate(calls)]
    return LLMReply(
        tool_calls=tcs,
        tokens=tokens,
        message={
            "role": "assistant",
            "content": None,
            "tool_calls": [
                {"id": t.id, "type": "function", "function": {"name": t.name, "arguments": t.arguments}} for t in tcs
            ],
        },
    )
