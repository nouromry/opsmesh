"""remediation-agent: turns a root-cause report into one dry-run change for a human to approve (port 8204).

Plan: the LLM picks at most one action, and only from the actions the report recommends. It may
look at the current state first, with read tools only. Code then checks the choice, works out the
arguments, runs the write tool as a dry-run and returns an ActionPlan with the diff and a
confirm_token. The agent never applies a change by itself.

Request approval: a separate code path with no LLM, called by the commander once it has checked
the plan. It sends exactly the plan's tool, arguments and confirm_token. The governance gateway
does not forward that call: its policy says require_approval, so it holds the request as a pending
approval until a human approves it, then sends it itself. Without a gateway nothing is sent.
"""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime, timedelta
from typing import Any

from a2a.types import AgentSkill
from pydantic import ValidationError
from starlette.applications import Starlette

from agents.common.a2a import AgentOutput, build_app, build_card, serve
from agents.common.errors import BAD_REQUEST, AgentError
from agents.common.identity import AgentIdentity
from agents.common.llm import LLM, LiteLLMClient, MeteredLLM, ask_json, parse_json, schema_prompt
from agents.common.loop import Budget, run_tool_loop
from agents.common.schema import (
    EXECUTABLE,
    MIN_RISK,
    ActionChoice,
    ActionPlan,
    AgentStats,
    ApprovalRequest,
    ApprovalTicket,
    PlanRequest,
)
from agents.common.security import UNTRUSTED_RULES, wrap_untrusted
from agents.common.specialist import resolve
from agents.common.toolbox import ToolBox, with_tools
from agents.common import telemetry
from agents.common.trace import Trace, configure_logging
from agents.identities import K8S_WRITE_TOOLS, REMEDIATION

RISK_ORDER = ["low", "medium", "high"]
ALLOWED_ARGS = {"restart_deployment": set(), "rollback_deployment": {"to_revision"},
                "scale_deployment": {"replicas"}, "patch_resources": {"memory_limit_mi"}}
MAX_REPLICAS, MAX_MEMORY_MI = 5, 512

INSTRUCTIONS = f"""\
You are the remediation agent for the ShopLite shop on Kubernetes. You get a root-cause report and a \
list of candidate actions. Choose at most ONE candidate, or "none".

- First check the current state with your read tools (list_pods, describe_deployment, \
get_rollout_history, get_events).
- Choose "none" if the service has already recovered: all pods ready and nothing failing now.
- A problem that started right after a rollout: rollback_deployment.
- OOMKilled: raise_memory_limit (or restart_service if memory use is a one-off).
- Overload with healthy pods: scale_up.
You cannot change anything. Code checks your choice, runs it as a dry-run, and a human decides.

{UNTRUSTED_RULES}"""


def _mi(quantity: str | None) -> int | None:
    if not quantity:
        return None
    if quantity.endswith("Gi"):
        return int(float(quantity[:-2]) * 1024)
    return int(float(quantity.removesuffix("Mi"))) if quantity.endswith("Mi") else None


def _text(result: Any) -> str:
    return " ".join(getattr(c, "text", "") for c in result.content)[:300]


class Remediation:
    def __init__(self, llm: LLM, identity: AgentIdentity, mcp: dict[str, Any] | None = None,
                 budget: Budget | None = None):
        self.llm = llm
        self.identity = identity
        self.endpoints = resolve(identity.mcp, mcp)
        self.budget = budget or Budget(max_tool_calls=4, max_tokens=30_000, max_seconds=90)

    async def handle(self, payload: dict[str, Any], _text: str) -> AgentOutput:
        if payload.get("mode") == "request_approval":
            ticket = await self.request_approval(ApprovalRequest.model_validate(payload))
            return AgentOutput("approval-ticket", ticket.model_dump(mode="json"))
        plan = await self.plan(PlanRequest.model_validate(payload))
        return AgentOutput("action-plan", plan.model_dump(mode="json"))

    # ---------- plan ----------

    async def plan(self, req: PlanRequest) -> ActionPlan:
        report = req.report
        start = time.monotonic()
        candidates = [(a.action, a.target, a.risk) for a in report.recommended_actions if a.action in EXECUTABLE]
        if not candidates:
            reason = ("The report recommends no action." if not report.recommended_actions else
                      "None of the recommended actions can be carried out by an agent; they need a human.")
            return ActionPlan(incident_id=report.incident_id, status="no_action", reason=reason)

        llm, trace = MeteredLLM(self.llm), Trace(report.incident_id, self.identity.name)

        def finish(plan: ActionPlan, stopped_by: str = "answer", tool_calls: int = 0) -> ActionPlan:
            plan.stats = AgentStats(agent=self.identity.name, model=llm.model, llm_calls=llm.calls, tokens=llm.tokens,
                                    tool_calls=tool_calls, duration_s=round(time.monotonic() - start, 1), stopped_by=stopped_by)
            plan.trace = trace.records
            return plan

        def nothing(reason: str) -> ActionPlan:
            return ActionPlan(incident_id=report.incident_id, status="no_action", reason=reason)

        async def work(box: ToolBox) -> ActionPlan:
            if not K8S_WRITE_TOOLS <= box.code_only:
                return finish(nothing("The Kubernetes write tools are not reachable, so no change can be prepared."))
            system = f"{INSTRUCTIONS}\n\nYou may make at most {self.budget.max_tool_calls} tool calls. {schema_prompt(ActionChoice)}"
            facts = report.model_dump(mode="json", include={"summary", "root_cause_service", "root_cause", "evidence",
                                                            "impacted_services"})
            options = [{"action": a, "target": t} for a, t, _ in candidates] + [{"action": "none"}]
            user = (f"Report:\n{json.dumps(wrap_untrusted(facts, 'incident report'))}\n\n"
                    f"Candidate actions (choose one):\n{json.dumps(options)}")
            loop = await run_tool_loop(llm, box, system, user, trace, self.budget)
            try:
                choice = parse_json(loop.answer, ActionChoice)
            except (ValueError, ValidationError):
                choice = await ask_json(llm, system, f"{user}\n\nTool results:\n{json.dumps(loop.results)}", ActionChoice)

            if choice.action == "none":
                return finish(nothing(choice.reason or "The agent found that no change is needed."), loop.stopped_by, loop.tool_calls)
            match = next(((a, t, r) for a, t, r in candidates if a == choice.action and t == choice.target), None)
            if match is None:  # also stops anything an injected instruction might have asked for
                return finish(nothing("The proposed action was not one of the report's recommendations, so nothing "
                                      "was prepared."), loop.stopped_by, loop.tool_calls)
            plan = await self._dry_run(box, trace, report.incident_id, choice, match[2])
            return finish(plan, loop.stopped_by, loop.tool_calls)

        try:
            return await with_tools(self.endpoints, self.identity.name, work, self.identity.auth, report.incident_id)
        except AgentError as e:
            e.llm_calls = llm.calls
            raise

    async def _call(self, box: ToolBox, trace: Trace, tool: str, args: dict[str, Any]) -> Any:
        started = time.monotonic()
        result = await box.call(tool, args)
        traced = {k: v for k, v in args.items() if k != "confirm_token"}
        trace.add("mcp_tool", tool, traced, time.monotonic() - started, "tool_error" if result.is_error else None)
        return result

    async def _dry_run(self, box: ToolBox, trace: Trace, incident_id: str, choice: ActionChoice, report_risk: str) -> ActionPlan:
        action, target = choice.action, choice.target
        tool = EXECUTABLE[action]

        def nothing(reason: str) -> ActionPlan:
            return ActionPlan(incident_id=incident_id, status="no_action", action="none", target=target, reason=reason)

        described = await self._call(box, trace, "describe_deployment", {"name": target})
        if described.is_error:
            return nothing(f"Could not read the deployment: {_text(described)}")
        now = described.structured_content
        args: dict[str, Any] = {}
        if action == "rollback_deployment":
            if choice.to_revision is not None:
                args["to_revision"] = int(choice.to_revision)
            undo = f"rollback_deployment(name={target}, to_revision={now['revision']}) to go back to the current release"
        elif action == "scale_up":
            current = int(now.get("replicas") or 1)
            replicas = current + 1 if choice.replicas is None else int(choice.replicas)  # 0 is a value, not "unset"
            if not current < replicas <= MAX_REPLICAS:  # scale_up may only add pods, never remove them
                return nothing(f"scale_up must raise replicas above {current} (at most {MAX_REPLICAS}); got {replicas}.")
            args["replicas"] = replicas
            undo = f"scale_deployment(name={target}, replicas={current})"
        elif action == "raise_memory_limit":
            current = _mi(now.get("memory_limit"))
            if current is None:
                return nothing("The current memory limit is unknown, so it cannot be raised safely.")
            limit = min(current * 2, MAX_MEMORY_MI) if choice.memory_limit_mi is None else int(choice.memory_limit_mi)
            if not current < limit <= MAX_MEMORY_MI:
                return nothing(f"raise_memory_limit must raise the limit above {current}Mi (at most {MAX_MEMORY_MI}Mi).")
            args["memory_limit_mi"] = limit
            undo = f"patch_resources(name={target}, memory_limit_mi={current})"
        else:
            undo = f"Nothing to undo: a restart keeps the pod spec. If pods do not recover, roll back to revision {now['revision']}."

        dry = await self._call(box, trace, tool, {"name": target, **args})
        if dry.is_error:
            return nothing(f"The dry-run was refused: {_text(dry)}")
        out = dry.structured_content
        risk = max(report_risk, MIN_RISK[action], key=RISK_ORDER.index)
        expires = datetime.now(UTC) + timedelta(seconds=int(out.get("expires_in_s", 0)))
        return ActionPlan(
            incident_id=incident_id, status="proposed", action=action, target=target, tool=tool, args=args,
            diff=out.get("diff", []), risk=risk, confirm_token=out.get("confirm_token"),
            expires_at=expires.isoformat(timespec="seconds"), rollback_plan=undo,
            reason=choice.reason or f"{action} on {target}",
        )

    # ---------- request approval ----------

    async def request_approval(self, req: ApprovalRequest) -> ApprovalTicket:
        plan = req.plan
        if plan.status != "proposed" or not plan.confirm_token or plan.tool not in K8S_WRITE_TOOLS:
            raise AgentError(BAD_REQUEST, "Only a proposed plan with a confirm_token can be submitted.")
        if plan.tool != EXECUTABLE.get(plan.action) or not set(plan.args) <= ALLOWED_ARGS[plan.tool]:
            raise AgentError(BAD_REQUEST, "The plan's tool or arguments do not match its action.")
        if not self.identity.auth.governed:
            return ApprovalTicket(status="not_requested", message="No governance gateway is configured, so nothing "
                                  "can be approved or applied. The dry-run stands as a proposal.")
        trace = Trace(plan.incident_id, self.identity.name)

        async def work(box: ToolBox) -> ApprovalTicket:
            args = {"name": plan.target, "namespace": plan.namespace, **plan.args, "confirm_token": plan.confirm_token}
            result = await self._call(box, trace, plan.tool, args)
            out = result.structured_content or {}
            gate = out.get("opsmesh_gateway") if isinstance(out, dict) else None
            if result.is_error and isinstance(gate, dict) and gate.get("decision") == "require_approval":
                return ApprovalTicket(status="pending", approval_id=gate.get("approval_id"),
                                      expires_at=gate.get("expires_at"), risk=gate.get("risk"),
                                      reasons=list(gate.get("reasons") or []), message=_text(result))
            if result.is_error:
                return ApprovalTicket(status="refused", message=_text(result))
            # Only when the gateway is in monitor or off mode: the change went through unapproved.
            return ApprovalTicket(status="applied", diff=out.get("diff", []),
                                  message="Applied without approval: the governance gateway is not enforcing.")

        return await with_tools(self.endpoints, self.identity.name, work, self.identity.auth, plan.incident_id)


def build(llm: LLM | None = None, mcp: dict[str, Any] | None = None, url: str | None = None,
          budget: Budget | None = None, identity: AgentIdentity = REMEDIATION) -> Starlette:
    agent = Remediation(llm or LiteLLMClient(), identity, mcp, budget)
    card = build_card(
        identity.name,
        "Prepares one Kubernetes change for a root-cause report as a dry-run with a diff. Never applies it by itself.",
        url or identity.public_url(),
        [
            AgentSkill(id="plan-remediation", name="Plan remediation",
                       description="Takes a root-cause report; returns an ActionPlan (dry-run diff, risk, confirm token, rollback plan).",
                       tags=["remediation", "kubernetes", "dry-run"]),
            AgentSkill(id="request-approval", name="Request approval",
                       description="Takes a checked plan; hands its write to the governance gateway, which holds it "
                                   "until a human approves it. Returns the approval ticket.",
                       tags=["remediation", "approval"]),
        ],
    )
    return build_app(card, agent.handle, auth=identity.auth)


def main() -> None:
    configure_logging()
    telemetry.setup("remediation-agent")
    serve(build(), REMEDIATION.port)


if __name__ == "__main__":
    main()
