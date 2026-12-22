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

# ---------------- investigate.py --apply (TEMPORARY until Phase 4) and run_all ----------------

def proposed_plan():
    from agents.common.schema import ActionPlan

    return ActionPlan(incident_id="inc-1", status="proposed", action="rollback_deployment", target="inventory",
                      tool="rollback_deployment", args={"to_revision": 2}, confirm_token="tok",
                      diff=[{"field": "version", "before": "v1.1.0", "after": "v1.0.0"}], risk="medium",
                      rollback_plan="rollback_deployment to_revision=3", reason="bad release")


@pytest.mark.parametrize("answer", ["", "n", "no", "yes please"])
def test_apply_needs_an_explicit_y(monkeypatch, capsys, answer):
    import scripts.investigate as inv

    monkeypatch.setattr("builtins.input", lambda _: answer)
    monkeypatch.setattr(inv, "apply", lambda *a, **k: pytest.fail("applied without a 'y'"))
    assert inv.review_and_apply({"action_plan": proposed_plan().model_dump(mode="json")}, "http://x") == 0
    out = capsys.readouterr().out
    assert "v1.1.0 -> v1.0.0" in out and "Not applied." in out


def test_apply_sends_the_plan_unchanged_on_y(monkeypatch, capsys):
    import scripts.investigate as inv
    from agents.common.schema import ApplyResult

    sent = []

    async def fake_apply(plan, url):
        sent.append(plan)
        return ApplyResult(applied=True, action=plan.action, target=plan.target, tool=plan.tool,
                           diff=plan.diff, message="applied")

    monkeypatch.setattr("builtins.input", lambda _: "y")
    monkeypatch.setattr(inv, "apply", fake_apply)
    assert inv.review_and_apply({"action_plan": proposed_plan().model_dump(mode="json")}, "http://x") == 0
    assert sent == [proposed_plan()]


def test_apply_with_nothing_proposed_asks_nothing(monkeypatch, capsys):
    import scripts.investigate as inv

    monkeypatch.setattr("builtins.input", lambda _: pytest.fail("asked"))
    assert inv.review_and_apply({"action_plan": None}, "http://x") == 0
    assert "Nothing to apply" in capsys.readouterr().out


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
