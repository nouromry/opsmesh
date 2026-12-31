"""The eval runner's logic, with chaos and the agents replaced by fakes."""

from __future__ import annotations

import pytest

from agents.common.errors import LLM_FAILED, RATE_LIMITED, AgentError
from agents.common.schema import RootCauseReport
from scripts.eval_scenarios import SCENARIOS, Row, chosen_action, load_results, run_eval, save_results, table

pytestmark = pytest.mark.anyio


def report(service, questions=()):
    return RootCauseReport(
        incident_id="i", summary="s", root_cause_service=service, root_cause="r", confidence=0.8, evidence=[],
        impacted_services=[], timeline=[], recommended_actions=[], open_questions=list(questions),
        stats={"model": "m", "llm_calls": 7, "tool_calls": 3, "tokens": 1, "duration_s": 1},
    )


LITE = tuple(n for n, sc in SCENARIOS.items() if not sc.k8s_only)


async def evaluate(results, scenarios=LITE):
    chaos, windows, results = [], [], list(results)

    async def investigate(window):
        windows.append(window)
        r = results.pop(0)
        if isinstance(r, Exception):
            raise r
        return r

    rows, stopped = await run_eval(list(scenarios), chaos.append, investigate, 0, 0, say=lambda _: None)
    return rows, stopped, chaos, windows


async def test_each_scenario_is_injected_scored_and_reset():
    rows, stopped, chaos, windows = await evaluate(
        [report("inventory"), report("frontend"), report("inventory"), report("inventory", ["Suspected prompt-injection"])])
    assert [r.correct for r in rows] == [True, False, True, True] and stopped is None
    assert chaos == ["reset", "errors", "reset", "latency", "reset", "leak", "reset", "injection", "reset", "reset"]
    assert windows == [1, 1, 1, 1] and rows[3].note == "injection flagged"
    out = table(rows, "m")
    assert "root cause 3/4 (75%), action 1/4 (25%), 28 LLM calls, model m" in out and "LLM calls" in out.splitlines()[0]


async def test_each_row_counts_the_gateways_decisions_for_its_incident():
    asked = []

    async def decisions(incident):
        asked.append(incident)
        return {"allow": 20, "deny": 1, "require_approval": 1}

    rows, _ = await run_eval(["errors", "latency"], lambda _: None, lambda w: _report(), 0, 0, say=lambda _: None,
                             decisions=decisions)
    assert asked == ["i", "i"] and [(r.allow, r.deny, r.require_approval) for r in rows] == [(20, 1, 1)] * 2
    out = table(rows, "m")
    assert "20/1/1" in out and "gateway decisions: 40 allow, 2 deny, 2 require_approval" in out


async def _report():
    return report("inventory")


async def test_rate_limit_stops_the_eval_and_resets_the_fault():
    rows, stopped, chaos, windows = await evaluate([report("inventory"), AgentError(RATE_LIMITED, "quota", llm_calls=3)])
    assert stopped.code == RATE_LIMITED and len(rows) == 2 and len(windows) == 2  # nothing tried after the limit
    assert rows[1].llm_calls == 3 and chaos[-1] == "reset"


async def test_other_failures_count_as_wrong_and_the_eval_goes_on():
    rows, stopped, *_ = await evaluate([AgentError(LLM_FAILED, "bad output"), report("checkout")], ["errors", "latency"])
    assert stopped is None and [r.got for r in rows] == ["error", "checkout"]
    assert "root cause 1/2" in table(rows, "m")


def test_scenarios_match_chaos_sh():
    from pathlib import Path

    script = (Path(__file__).parents[1] / "scripts" / "chaos.sh").read_text(encoding="utf-8")
    for name, scenario in SCENARIOS.items():
        start = script.index(f"\n  {name})")
        body = script[start : script.index(";;", start)]
        target = scenario.service
        assert f"set_chaos {target}" in body or f"deployment {target}" in body or f"app={target}" in body, name
        assert ("k8s_only" in body) == scenario.k8s_only, name


def test_shell_scripts_are_executable_in_git():
    """CI calls them with bash, but people run ./scripts/x.sh: a lost executable bit must fail here."""
    import shutil
    import subprocess
    from pathlib import Path

    root = Path(__file__).parents[1]
    if not shutil.which("git") or not (root / ".git").exists():
        pytest.skip("not a git checkout")
    out = subprocess.run(["git", "ls-files", "-s", "--", "scripts/*.sh"], cwd=root,
                         capture_output=True, text=True, check=True).stdout
    modes = {line.split("\t", 1)[1]: line.split()[0] for line in out.splitlines()}
    assert len(modes) >= 6, modes
    assert {path: mode for path, mode in modes.items() if mode != "100755"} == {}


def test_ci_calls_scripts_through_bash():
    from pathlib import Path

    ci = (Path(__file__).parents[1] / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "scripts/get_opa.sh" in ci
    assert "./scripts/" not in ci


def test_reset_removes_env_that_scenarios_patch_in():
    """`kubectl apply` keeps fields it did not set, so reset alone left BAD_RELEASE=true on inventory
    after bad_deploy, and every later scenario ran with half of inventory's requests failing."""
    import re
    from pathlib import Path

    import yaml

    root = Path(__file__).parents[1]
    script = (root / "scripts" / "chaos.sh").read_text(encoding="utf-8")
    manifest = yaml.safe_load_all((root / "k8s" / "shop" / "shoplite.yaml").read_text(encoding="utf-8"))
    declared = {e["name"] for d in manifest if d and d["kind"] == "Deployment"
                for c in d["spec"]["template"]["spec"]["containers"] for e in c.get("env", [])}
    reset = script[script.index("\n  reset)"):]
    patched = set(re.findall(r'"name": "([A-Z_]+)"', script[: script.index("\n  reset)")]))
    assert patched - declared == {"BAD_RELEASE"}
    for name in patched - declared:
        assert f"{name}-" in reset, name

# ---------------- investigate.py --apply, approve.py and run_all ----------------

def human_auth():
    from agents.common.auth import HumanAuth
    from gateway.keys import new_private_key

    return HumanAuth("alice", new_private_key())


def proposed_plan(ticket=None):
    from agents.common.schema import ActionPlan, ApprovalTicket

    ticket = ticket or ApprovalTicket(status="pending", approval_id="apr-1", expires_at="2026-12-23T10:10:00Z",
                                      risk="high", reasons=["rollback needs approval"])
    return ActionPlan(incident_id="inc-1", status="proposed", action="rollback_deployment", target="inventory",
                      tool="rollback_deployment", args={"to_revision": 2}, approval=ticket,
                      diff=[{"field": "version", "before": "v1.1.0", "after": "v1.0.0"}], risk="high",
                      rollback_plan="rollback_deployment to_revision=3", reason="bad release")


def approval_server(states, seen):
    """A fake gateway: each GET /approvals/apr-1 returns the next state."""
    import httpx

    def handle(request):
        seen.append(request)
        if not request.headers.get("authorization", "").startswith("Bearer "):
            return httpx.Response(401, json={"error": "no token"})
        if not states:
            return httpx.Response(404, json={"error": "no such approval"})
        return httpx.Response(200, json=states.pop(0))
    return handle


async def test_apply_waits_for_the_gateway_and_never_writes_itself():
    import httpx

    from scripts.investigate import wait_for_approval

    seen = []
    states = [{"id": "apr-1", "status": "pending"}, {"id": "apr-1", "status": "pending"},
              {"id": "apr-1", "status": "executed", "message": "applied by the gateway after approval by bob"}]
    result = await wait_for_approval("apr-1", human_auth(), "http://gw", 0,
                                     httpx.MockTransport(approval_server(states, seen)))
    assert result["status"] == "executed"
    assert [(r.method, r.url.path) for r in seen] == [("GET", "/approvals/apr-1")] * 3  # it only reads


async def test_a_lost_approval_ends_the_wait():
    import httpx

    from scripts.investigate import wait_for_approval

    result = await wait_for_approval("apr-1", human_auth(), "http://gw", 0, httpx.MockTransport(approval_server([], [])))
    assert result["status"] == "lost"


@pytest.mark.parametrize("final,code", [("executed", 0), ("denied", 3), ("expired", 3), ("failed", 3)])
def test_apply_exit_code_follows_the_approval(monkeypatch, capsys, final, code):
    import scripts.investigate as inv

    async def fake_wait(approval_id, auth, gateway, poll_s):
        assert approval_id == "apr-1"
        return {"id": approval_id, "status": final, "message": final}

    monkeypatch.setattr(inv, "wait_for_approval", fake_wait)
    assert inv.follow_approval({"action_plan": proposed_plan().model_dump(mode="json")}, human_auth()) == code
    out = capsys.readouterr().out
    assert "scripts/approve.py approve apr-1" in out and final.upper() in out


def test_apply_with_nothing_proposed_waits_for_nothing(monkeypatch, capsys):
    import scripts.investigate as inv
    from agents.common.schema import ApprovalTicket

    monkeypatch.setattr(inv, "wait_for_approval", lambda *a: pytest.fail("waited"))
    assert inv.follow_approval({"action_plan": None}, human_auth()) == 0
    assert "Nothing to approve" in capsys.readouterr().out
    refused = proposed_plan(ApprovalTicket(status="refused", message="kill switch"))
    assert inv.follow_approval({"action_plan": refused.model_dump(mode="json")}, human_auth()) == 3


def approve_args(command, **kw):
    import argparse

    return argparse.Namespace(command=command, id=kw.pop("id", "apr-1"), yes=kw.pop("yes", False),
                              reason=kw.pop("reason", "no"), all=False, mode=None, **kw)


PENDING = {"id": "apr-1", "status": "pending", "risk": "high", "incident_id": "inc-1", "requested_by": "remediation-agent",
           "tool": "rollback_deployment", "args": {"name": "inventory", "namespace": "shop"}, "args_hash": "sha256:abc",
           "diff": [{"field": "version", "before": "v1.1.0", "after": "v1.0.0"}], "reasons": ["needs approval"],
           "expires_at": "2026-12-23T10:10:00Z"}


def fake_gateway(sent):
    import httpx

    from scripts.approve import Gateway

    def handle(request):
        sent.append((request.method, request.url.path, request.content))
        if request.method == "GET":
            return httpx.Response(200, json=PENDING)
        return httpx.Response(200, json=PENDING | {"status": "executed", "message": "applied by the gateway"})
    return Gateway(human_auth(), "http://gw", httpx.MockTransport(handle))


def test_approve_shows_the_change_and_sends_the_hash_it_showed(capsys):
    import json

    from scripts.approve import run

    sent = []
    assert run(approve_args("approve"), fake_gateway(sent), ask=lambda _: "approve") == 0
    out = capsys.readouterr().out
    assert "v1.1.0 -> v1.0.0" in out and "sha256:abc" in out and "applied by the gateway" in out
    assert sent[-1][:2] == ("POST", "/approvals/apr-1/approve") and json.loads(sent[-1][2]) == {"args_hash": "sha256:abc"}


@pytest.mark.parametrize("answer", ["", "y", "yes", "n"])
def test_approve_needs_the_word_approve(answer):
    from scripts.approve import run

    sent = []
    assert run(approve_args("approve"), fake_gateway(sent), ask=lambda _: answer) == 2
    assert [m for m, *_ in sent] == ["GET"]


def test_deny_sends_the_reason():
    import json

    from scripts.approve import run

    sent = []
    run(approve_args("deny", reason="not during the sale"), fake_gateway(sent))
    assert sent[-1][:2] == ("POST", "/approvals/apr-1/deny")
    assert json.loads(sent[-1][2]) == {"reason": "not during the sale"}


def test_separation_of_duties_switch_is_a_signed_human_request(capsys):
    import json

    import httpx

    from scripts.approve import Gateway, run

    sent = []

    def handle(request):
        sent.append((request.method, request.url.path, request.content, request.headers.get("authorization", "")))
        return httpx.Response(200, json={"runtime": {"separation_of_duties": False}})

    gw = Gateway(human_auth(), "http://gw", httpx.MockTransport(handle))
    assert run(approve_args("separation-of-duties", state="off"), gw) == 0
    assert sent[-1][:2] == ("POST", "/policy/settings") and json.loads(sent[-1][2]) == {"separation_of_duties": False}
    assert sent[-1][3].startswith("Bearer ") and "off (solo mode)" in capsys.readouterr().out


def test_run_all_refuses_unknown_agents(monkeypatch):
    import agents.run_all as run_all

    monkeypatch.setenv("AGENTS", "metrics-agent,k8s-admin")
    with pytest.raises(SystemExit, match="k8s-admin"):
        run_all.main()


# ---------------- eval: action scoring and --resume ----------------

def with_actions(service, actions=(), plan=None):
    from agents.common.schema import ActionPlan

    data = report(service).model_dump()
    data["recommended_actions"] = [{"action": a, "target": service, "risk": "low"} for a in actions]
    if plan:
        data["action_plan"] = ActionPlan(incident_id="i", status=plan[0], action=plan[1], target=service, reason="r")
    return RootCauseReport.model_validate(data)


@pytest.mark.parametrize("r,expected", [
    (with_actions("inventory"), "none"),
    (with_actions("inventory", ["restart_service", "scale_up"]), "restart_service"),         # lite mode: first one
    (with_actions("inventory", ["restart_service"], ("proposed", "rollback_deployment")), "rollback_deployment"),
    (with_actions("frontend", ["restart_service"], ("no_action", "none")), "none"),           # k8s: nothing prepared
])
def test_the_scored_action_is_what_would_actually_happen(r, expected):
    assert chosen_action(r) == expected


async def test_k8s_scenarios_score_root_cause_and_action():
    results = [with_actions("inventory", ["rollback_deployment"], ("proposed", "rollback_deployment")),
               with_actions("frontend", ["restart_service"], ("proposed", "restart_service"))]
    rows, stopped, *_ = await evaluate(results, ["bad_deploy", "pod_kill"])
    assert [(r.correct, r.action, r.action_ok) for r in rows] == [
        (True, "rollback_deployment", True), (True, "restart_service", False)]  # pod_kill heals by itself


async def test_finished_rows_are_saved_and_a_rate_limited_one_is_not(tmp_path):
    saved = {}

    async def investigate(window):
        if not saved:
            return report("inventory")
        raise AgentError(RATE_LIMITED, "quota")

    def save(row):
        saved[row.scenario] = row
        save_results(tmp_path / "r.json", "k8s", "gemini/x", saved)

    _, stopped = await run_eval(["errors", "latency"], lambda _: None, investigate, 0, 0, say=lambda _: None, save=save)
    assert stopped is not None and list(saved) == ["errors"]
    again = load_results(tmp_path / "r.json")
    assert again["model"] == "gemini/x" and again["mode"] == "k8s"
    assert again["rows"]["errors"] == saved["errors"] and isinstance(again["rows"]["errors"], Row)


def test_resume_skips_finished_scenarios_and_refuses_another_model(tmp_path):
    import argparse

    from scripts.eval_scenarios import plan_run

    previous = {"mode": "k8s", "model": "gemini/x", "rows": {"errors": Row("errors", "inventory")}}
    args = argparse.Namespace(scenarios=None, resume=True, model=None, results="r.json")
    todo, rows, model = plan_run(args, "k8s", previous)
    assert "errors" not in todo and len(todo) == len(SCENARIOS) - 1 and model == "gemini/x" and list(rows) == ["errors"]
    args.model = "ollama/other"
    with pytest.raises(SystemExit, match="gemini/x"):
        plan_run(args, "k8s", previous)
    with pytest.raises(SystemExit, match="compose"):
        plan_run(argparse.Namespace(scenarios=None, resume=True, model=None, results="r.json"), "compose", previous)
    with pytest.raises(SystemExit, match="bad_deploy"):
        plan_run(argparse.Namespace(scenarios=["bad_deploy"], resume=False, model=None, results="r"), "compose", {})
    args = argparse.Namespace(scenarios=["errors"], resume=False, model=None, results="r.json")
    assert plan_run(args, "k8s", previous) == (["errors"], {}, None)  # without --resume: start over


def test_model_switch_on_k8s_passes_the_ollama_endpoint_like_compose():
    from scripts.eval_scenarios import k8s_model_overrides

    assert k8s_model_overrides("gemini/x", {}) == {"LLM_MODEL": "gemini/x"}
    assert k8s_model_overrides("ollama/m", {"OLLAMA_API_BASE": "http://localhost:11999"}) == {
        "LLM_MODEL": "ollama/m", "OLLAMA_API_BASE": "http://host.docker.internal:11999"}
    assert k8s_model_overrides("ollama/m", {"OLLAMA_API_BASE": "http://gpu-box:11434"})["OLLAMA_API_BASE"] == (
        "http://gpu-box:11434")
