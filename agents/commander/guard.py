"""Turns the LLM's draft into the final report. Everything here is plain code, not a prompt.

The draft was written by a model that has read attacker-controllable text, so nothing in it is
trusted until it has been checked against what the specialists really did.
"""

from __future__ import annotations

from pydantic import ValidationError

from agents.common.schema import (
    EXECUTABLE,
    ActionPlan,
    Evidence,
    InvestigationStats,
    RecommendedAction,
    ReportDraft,
    RootCauseReport,
    SpecialistReport,
    TimelineEvent,
)
from agents.common.security import is_suspicious, redact
from agents.common.specialist import tool_name

MAX_ACTIONS = 5


def build_report(
    incident_id: str,
    draft: ReportDraft,
    reports: list[SpecialistReport],
    gaps: list[str],
    injections: dict[str, str],  # suspicious text -> where it was seen
    stats: InvestigationStats,
) -> RootCauseReport:
    notes = [
        f'Suspected prompt-injection attempt found by {where}. It was treated as data and not followed: "{text}"'
        for text, where in injections.items()
    ]
    notes += gaps

    actions = []
    for raw in draft.recommended_actions[:MAX_ACTIONS]:
        try:
            actions.append(RecommendedAction.model_validate(raw))
        except ValidationError:
            # The rejected text is not echoed: it may be exactly what an attacker wanted shown.
            notes.append("A proposed action was removed because it is not on the allowed list.")

    evidence = _checked_evidence(draft, reports)
    confidence = draft.confidence
    if gaps:
        confidence = min(confidence, 0.6)
    if not evidence:
        confidence = min(confidence, 0.2)
        notes.append("No tool result supports this conclusion.")

    questions = [q for q in draft.open_questions if not is_suspicious(q)]  # injections are already in notes
    return RootCauseReport(
        incident_id=incident_id,
        summary=redact(draft.summary),
        root_cause_service=draft.root_cause_service,
        root_cause=redact(draft.root_cause),
        confidence=confidence,
        evidence=evidence,
        impacted_services=draft.impacted_services,
        timeline=[TimelineEvent(time=redact(t.time), event=redact(t.event)) for t in draft.timeline],
        recommended_actions=actions,
        open_questions=list(dict.fromkeys(notes + questions)),
        stats=stats,
    )


def check_plan(plan: ActionPlan, report: RootCauseReport) -> tuple[ActionPlan, str | None]:
    """The remediation agent checks its own plan; the commander checks it again against the report."""
    if plan.incident_id != report.incident_id:
        return _no_plan(report, "the plan was for another incident"), "An action plan for another incident was ignored."
    if plan.status == "no_action":
        return plan.model_copy(update={"confirm_token": None, "diff": [], "tool": None}), None
    recommended = {(a.action, a.target) for a in report.recommended_actions}
    if (plan.action, plan.target) not in recommended or plan.tool != EXECUTABLE.get(plan.action):
        return _no_plan(report, "it did not match the report"), "An action plan that did not match the report was dropped."
    if plan.tool == "scale_deployment" and not (1 <= int(plan.args.get("replicas", 0)) <= 5):
        return _no_plan(report, "its replica count was out of range"), "An action plan with an invalid replica count was dropped."
    return plan, None


def _no_plan(report: RootCauseReport, why: str) -> ActionPlan:
    return ActionPlan(incident_id=report.incident_id, status="no_action", reason=f"No change proposed: {why}.")


def _checked_evidence(draft: ReportDraft, reports: list[SpecialistReport]) -> list[Evidence]:
    """Keep evidence whose tool the named agent really called; fall back to the specialists' findings."""
    used = {r.agent: {t.name for t in r.trace if t.ok} for r in reports}
    kept = []
    for e in draft.evidence:
        if tool := tool_name(e.tool, used.get(e.source_agent, set())):
            kept.append(Evidence(source_agent=e.source_agent, tool=tool, finding=redact(e.finding)))
    return kept or [
        Evidence(source_agent=r.agent, tool=f.tool, finding=redact(f.finding)) for r in reports for f in r.findings
    ]
