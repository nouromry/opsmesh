"""Data contracts between the agents, and the final root-cause report."""

from __future__ import annotations

import re
from typing import Annotated, Any, Literal

from pydantic import BaseModel, BeforeValidator, Field, field_validator

from agents.common.trace import TraceRecord

# Must match mcp_servers.common.KNOWN_SERVICES (checked by a test). Not imported from there,
# because the commander has no business depending on MCP code.
KNOWN_SERVICES = ("frontend", "checkout", "inventory")

INCIDENT_ID = r"^[A-Za-z0-9._-]{1,64}$"


def known_service(value: Any) -> str | None:
    """Models write "Inventory" or "inventory service"; anything that isn't a known service is None."""
    words = re.findall(r"[a-z]+", str(value or "").lower())
    hits = {w for w in words if w in KNOWN_SERVICES}
    return hits.pop() if len(hits) == 1 else None


def _clamp01(value: Any) -> float:
    try:
        v = float(value)
    except (TypeError, ValueError):
        return 0.0
    if 1 < v <= 100:  # some models answer in percent
        v /= 100
    return min(1.0, max(0.0, v))


def _known_services(value: Any) -> list[str]:
    items = value if isinstance(value, list) else [value]
    return list(dict.fromkeys(s for s in map(known_service, items) if s))


Service = Annotated[str | None, BeforeValidator(known_service)]
Services = Annotated[list[str], BeforeValidator(_known_services)]
Confidence = Annotated[float, BeforeValidator(_clamp01)]


# ---------- requests ----------

class InvestigationRequest(BaseModel):
    incident_id: str | None = Field(None, pattern=INCIDENT_ID)
    alert: str = Field("Investigate the current state of the shop.", max_length=4000)
    window_minutes: int = Field(10, ge=1, le=60)


class SpecialistRequest(BaseModel):
    incident_id: str = Field(pattern=INCIDENT_ID)
    question: str = Field(max_length=2000)
    window_minutes: int = Field(10, ge=1, le=60)


# ---------- specialist output ----------

class Finding(BaseModel):
    tool: str = Field(description="name of the tool call that showed this")
    service: Service = Field(None, description="service the finding is about")
    finding: str = Field(description="one factual sentence with numbers")


class FindingsDraft(BaseModel):
    """What the specialist's LLM writes."""

    summary: str = Field("", description="two sentences at most")
    suspected_service: Service = Field(None, description="service where the problem starts, or null")
    findings: list[Finding] = Field(default_factory=list)
    open_questions: list[str] = Field(default_factory=list)


class AgentStats(BaseModel):
    agent: str
    model: str
    llm_calls: int = 0
    tool_calls: int = 0
    tokens: int = 0
    duration_s: float = 0.0
    stopped_by: str = "answer"


class SpecialistReport(FindingsDraft):
    """The draft plus the fields that code fills in, which the LLM cannot influence."""

    agent: str
    suspected_injections: list[str] = Field(default_factory=list)
    trace: list[TraceRecord] = Field(default_factory=list)
    stats: AgentStats


# ---------- final report ----------

# A closed list. Destructive actions such as "scale to 0" or "delete" cannot be expressed at all.
ActionType = Literal[
    "restart_service",
    "rollback_deployment",
    "scale_up",
    "increase_connection_pool",
    "raise_memory_limit",
    "tune_timeouts",
    "enable_circuit_breaker",
    "page_service_owner",
]


class Evidence(BaseModel):
    source_agent: str
    tool: str
    finding: str


class TimelineEvent(BaseModel):
    time: str = ""
    event: str


class RecommendedAction(BaseModel):
    """A proposal only. Nothing in Phase 2 can execute it."""

    action: ActionType
    target: str
    risk: Literal["low", "medium", "high"]

    @field_validator("target")
    @classmethod
    def _target_is_known(cls, v: str) -> str:
        service = known_service(v)
        if service is None:
            raise ValueError(f"target must be one of {', '.join(KNOWN_SERVICES)}")
        return service


class ReportDraft(BaseModel):
    """What the commander's LLM writes. Checked by the guard before it becomes a report."""

    summary: str
    root_cause_service: Service = None
    root_cause: str = Field(description="one sentence")
    confidence: Confidence = Field(0.0, description="0 to 1")
    evidence: list[Evidence] = Field(default_factory=list)
    impacted_services: Services = Field(default_factory=list)
    timeline: list[TimelineEvent] = Field(default_factory=list)
    # Raw dicts: one bad action is dropped on its own instead of rejecting the whole report.
    recommended_actions: list[dict[str, Any]] = Field(
        default_factory=list,
        description='items: {"action", "target", "risk"}; action is one of ' + ", ".join(ActionType.__args__)
        + "; target is a service; risk is low, medium or high",
    )
    open_questions: list[str] = Field(default_factory=list)


class InvestigationStats(BaseModel):
    model: str
    llm_calls: int
    tool_calls: int
    tokens: int
    duration_s: float
    agents: list[AgentStats] = Field(default_factory=list)


class RootCauseReport(BaseModel):
    incident_id: str
    summary: str
    root_cause_service: str | None
    root_cause: str
    confidence: float = Field(ge=0, le=1)
    evidence: list[Evidence]
    impacted_services: list[str]
    timeline: list[TimelineEvent]
    recommended_actions: list[RecommendedAction]
    open_questions: list[str]
    stats: InvestigationStats

    def to_markdown(self) -> str:
        t = _md
        lines = [
            f"# Incident {t(self.incident_id)}",
            "",
            t(self.summary),
            "",
            f"**Root cause service:** {self.root_cause_service or 'not determined'}  ",
            f"**Root cause:** {t(self.root_cause)}  ",
            f"**Confidence:** {self.confidence:.0%}  ",
            f"**Impacted services:** {', '.join(self.impacted_services) or 'none identified'}",
            "",
            "## Evidence",
            *([f"- {t(e.finding)} _({t(e.source_agent)}, {t(e.tool)})_" for e in self.evidence] or ["- none"]),
            "",
            "## Timeline",
            *([f"- {t(e.time) + ': ' if e.time else ''}{t(e.event)}" for e in self.timeline] or ["- not established"]),
            "",
            "## Recommended actions (proposals only, nothing was executed)",
            *([f"- {a.action} on {a.target} (risk: {a.risk})" for a in self.recommended_actions] or ["- none"]),
            "",
            "## Open questions",
            *([f"- {t(q)}" for q in self.open_questions] or ["- none"]),
            "",
            "## Cost",
            f"{self.stats.llm_calls} LLM calls, {self.stats.tool_calls} tool calls, {self.stats.tokens} tokens, "
            f"{self.stats.duration_s:.0f}s, model {t(self.stats.model)}",
        ]
        return "\n".join(lines) + "\n"


def _md(text: str) -> str:
    """Report text can quote log lines, so neutralise links, images, HTML and extra lines."""
    return re.sub(r"([\\`*\[\]<>|#])", r"\\\1", " ".join(text.split()))
