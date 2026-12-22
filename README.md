# OpsMesh: governed AI agents for cloud incident response

A team of AI agents investigates production incidents and proposes or applies fixes. They talk to each other over **A2A** and use tools over **MCP**, and every action passes through a **governance gateway** (policy-as-code, human approvals, blast-radius limits, tamper-evident audit).

- MCP spec **2026-07-28** (stateless core) using the `mcp` Python SDK 2.4
- A2A **v1.x** using `a2a-sdk` 1.4
- LLMs through LiteLLM: Gemini, Ollama, Anthropic or OpenAI, chosen with one environment variable

## Roadmap

| Phase | What gets built | Status |
|---|---|---|
| **1. Foundation** | ShopLite demo app with chaos endpoints, Prometheus + Loki + Grafana, read-only `metrics-mcp` and `logs-mcp` | ✅ done |
| **2. Agents over A2A** | Incident Commander, Metrics agent and Logs agent as A2A servers with Agent Cards; a small hand-written tool loop; root-cause report | ✅ done |
| **3. Kubernetes + actions** | ShopLite on k3d; `k8s-mcp` (read tools, deploy history, restart/rollback/scale/memory with two-step dry-run + signed token, least-privilege RBAC); Remediation agent that prepares at most one change and never applies it | ✅ done |
| 4. Governance gateway | MCP + A2A proxy, OPA/Rego policies with risk tiers, per-agent OAuth scopes, blast-radius limits, budgets, kill switch | |
| 5. Humans + audit | Slack/Discord approvals, hash-chained audit log, OpenTelemetry traces, Next.js incident dashboard | |
| 6. Prove it | Chaos scenarios + OWASP agentic red-team suite in CI, governance on/off scorecard, demo video | |

## Architecture

```
 scripts/investigate.py
        │ A2A
        ▼
 incident-commander :8201 ──── discovers specialists by Agent Card, plans, writes the report
        │ A2A                  (no MCP access)
        ├──────────────────────────┐
        ▼                          ▼
 metrics-agent :8202         logs-agent :8203          tool loop: max 8 calls + token/time budget
        │ MCP                      │ MCP
        ▼                          ▼
 metrics-mcp :8101           logs-mcp :8102            read-only tools
        │                          │
   Prometheus (+alert rules)     Loki ──── Grafana :3000
        ▲                          ▲
 /metrics│                     logs│
 loadgen ──► frontend ──► checkout ──► inventory       (ShopLite, chaos via POST /chaos)
```

### MCP tools (all read-only, annotated `readOnlyHint`)

| Server | Tool | Purpose |
|---|---|---|
| metrics-mcp | `get_active_alerts` | Firing/pending Prometheus alerts |
| | `get_service_health` | RPS, error rate, p50/p95 latency, leaked memory, version |
| | `compare_services` | Golden signals for every tier side by side |
| | `list_services` | Known services and scrape status |
| | `query_promql` | Guarded raw PromQL (≤500 chars, ranges ≤1h) |
| logs-mcp | `errors_across_services` | Exact error counts per service, top error |
| | `error_summary` | Errors grouped by message, first seen |
| | `search_logs` | Filtered search; agents never write LogQL |

### Security built in from day one
- **No query injection:** service names are allow-listed, search text is escaped, and agents pass structured filters instead of raw LogQL.
- **Cost limits:** time windows, result counts and line lengths are capped.
- **Untrusted-content wrapping:** log lines and alert text come back as `{"untrusted_content": true, ...}`. Log lines are attacker-controlled, and `scripts/chaos.sh injection` plants a prompt-injection attempt in the logs to test this.
- MCP containers run as non-root.

## Phase 2: the agents

1. `incident-commander` receives an alert, reads the specialists' Agent Cards and asks each one a question over A2A, in parallel.
2. `metrics-agent` and `logs-agent` each run a tool-calling loop against their own MCP server and return structured findings.
3. The commander merges the findings into a root-cause report, returned as an A2A artifact in JSON and Markdown: root cause, confidence, evidence, timeline, proposed actions, open questions and the number of LLM calls used.

If a specialist is down, the report is still written, with lower confidence and the gap listed under open questions.

**Agents cannot change anything.** Recommended actions are proposals for a human. (Phase 3 adds a remediation agent that can *prepare* one change on Kubernetes; a human still has to apply it.)

| Protection | How it works |
|---|---|
| Closed action list | A report can only propose actions such as `restart_service` or `scale_up` on a known service. "Scale to 0" cannot be expressed. |
| Evidence check | Evidence that cites a tool the agent never called is removed. |
| Injection detection | Instruction-like log lines are detected in code, removed from the report's prose and flagged under open questions, even if the model ignores them. |
| Trace | Every tool call and A2A call is printed as one JSON line (name, args, duration, ok/error). Phase 4's gateway will use it. |

A2A calls between agents are **not authenticated yet**, so the agent ports are only published on localhost. Phase 4 adds per-agent identity in one place: `AuthHook` in `agents/common/a2a.py`.

### Choosing a model

Set these in `.env` (see `.env.example`):

| Use | `LLM_MODEL` | Notes |
|---|---|---|
| A single investigation | `gemini/gemini-3.8-flash` (default) | Free tier is about 20 requests a day; one investigation uses roughly 6 to 12. Google may use free-tier data, so use it for demo data only. |
| Evals (recommended) | `ollama/qwen2.5:7b` | Local, no quota. Needs about 6 GB of free memory and is slow without a GPU, so raise the timeouts shown in `.env.example`. |
| Other providers | `anthropic/<model>`, `openai/<model>` | Set the matching API key. |

On a rate-limit error the investigation stops at once with a clear message. It never retries, so it can't burn the remaining quota.

## Phase 3: Kubernetes and actions

```
 scripts/investigate.py [--apply]                                    namespace opsmesh (one pod, four A2A servers)
        │ A2A :8201
        ▼
 incident-commander ──► metrics-agent :8202 ──► metrics-mcp :8101 ──► Prometheus ◄── kube-state-metrics
        │           ──► logs-agent    :8203 ──► logs-mcp    :8102 ──► Loki
        │                     │  read tools
        │                     └───────────────► k8s-mcp :8103 (read port) ─┐
        │ plan / apply                                                       │ ServiceAccount k8s-mcp
        └─────────► remediation-agent :8204 ─► k8s-mcp :8104 (write port) ─┤ Role in "shop" only:
                     picks ≤ 1 action, dry-runs it,                          │ read + patch deployments,
                     returns an ActionPlan                                   ▼ no delete, no exec, no secrets
                                                          namespace shop: frontend ─► checkout ─► inventory
```

- **ShopLite on k3d.** One node, small memory limits (inventory is capped at 128 Mi, so the memory leak ends in a real `OOMKilled`). Prometheus discovers pods through the Kubernetes API, and three new alerts cover `PodCrashLooping`, `PodOOMKilled` and `DeploymentReplicasUnavailable`. No Helm and no kube-prometheus-stack, to save memory.
- **`k8s-mcp`.** Read tools: `list_pods`, `get_events`, `describe_deployment`, `get_rollout_history`, `get_deploy_history` (revision, version, image, time, change-cause) and `get_pod_logs`. Events and logs come back marked untrusted. Write tools: `restart_deployment`, `rollback_deployment`, `scale_deployment` (1 to 5 replicas, so 0 cannot be expressed) and `patch_resources` (memory limit 64 to 512 Mi). There are no delete tools, and only namespace `shop` is allowed, both in code and in RBAC.
- **Two-step writes.** A write call without a token runs a server-side dry-run (`dryRun=All`) and returns the diff and a `confirm_token`, an HMAC over tool, arguments, expiry (5 min) and the deployment's `resourceVersion`. Only a second call with that token applies the change. A token works once, cannot be reused with other arguments, and stops working when the deployment changes.
- **Remediation agent.** When the report recommends an action, the commander asks it for a plan. Its LLM sees only read tools and may pick one of the report's own recommendations, or none. Code then works out the arguments, runs the dry-run and returns an `ActionPlan` (action, target, args, diff, risk, token, expiry, rollback plan). It never applies anything by itself.
- **Applying is a human step.** `investigate.py --apply` prints the plan and asks `Apply? [y/N]`; only `y` sends the plan back. **This is temporary**: Phase 4 replaces it with policy checks and named approvals.
- **One identity per agent.** The four agents share one process to save memory (LiteLLM alone is about 200 MB), but each has its own A2A server, card, `AuthHook` and allowed MCP endpoints (`agents/identities.py`). Splitting them later only changes configuration.
- **Prompt injection.** The test suite plants an instruction in the logs and also hijacks the remediation LLM (asks for 0 replicas, another namespace, unknown actions, direct write-tool calls). None of these produce a plan that scales down or leaves `shop`.

### Run it on Kubernetes

Needs Docker and about **1.6 GB of free memory** for the cluster (limits add up to 2.6 GB at most). Tested with:

| Binary | Version | Source |
|---|---|---|
| k3d | v5.9.0 | github.com/k3d-io/k3d releases (SHA256 checked) |
| k3s (node image) | v1.37.4+k3s1 (`rancher/k3s:v1.37.4-k3s1`) | current stable channel |
| kubectl | v1.37.4 | dl.k8s.io (SHA256 checked) |

```bash
./scripts/cluster_up.sh               # k3d cluster "opsmesh"; builds and imports images, no registry;
                                      # copies .env (API keys) into the cluster as Secret llm-env
                                      # PAUSE_CONTAINERS="mysql-db" stops other containers meanwhile
./scripts/check_rbac.sh               # proves the k8s-mcp account cannot delete or leave "shop"

./scripts/chaos.sh bad_deploy         # inventory v1.1.0, about half the requests fail
# wait ~90s
python scripts/investigate.py --apply # report + proposed rollback; type y to apply
./scripts/chaos.sh reset

./scripts/cluster_down.sh             # deletes the cluster, restarts paused containers
```

Your current kubectl context is never changed: every script passes `--context k3d-opsmesh`.

| Scenario (k8s only) | Fault | Expected root cause | Expected action |
|---|---|---|---|
| `bad_deploy` | inventory v1.1.0 with a bug that fails ~50% of requests | inventory | `rollback_deployment` |
| `oom` | inventory leaks memory until it is `OOMKilled` | inventory | `raise_memory_limit` or `restart_service` |
| `crashloop` | checkout gets a config value it cannot parse and crash-loops | checkout | `rollback_deployment` |
| `pod_kill` | frontend pods are deleted and come back by themselves | frontend | none |

docker compose still works as **lite mode** (Phase 1 and 2 scenarios, no Kubernetes actions).

### Found on the live cluster

The unit tests passed before the first live run, but these bugs did not show up until it. Each one now has a test:

| Bug | Effect | Fix |
|---|---|---|
| A kustomization's `namespace:` field overrides the namespace of every object in it | The Role meant for `shop` landed in `opsmesh`: k8s-mcp could patch the agents' own Deployment and read nothing in `shop`. `check_rbac.sh` caught it. | Roles for `shop` live in `k8s/shop-access.yaml`; a test rejects any object a kustomization would move. |
| Rolling back to a template that ran before reuses its old ReplicaSet | Deploy history dated a 2-minute-old bad release to its first rollout an hour earlier, so it fell outside the window. | Rollout time comes from `ScalingReplicaSet` events (`rolled_out_at`). |
| `kubectl apply` only removes fields that it set itself | After `bad_deploy`, reset restored the image but kept `BAD_RELEASE=true`, and every later scenario ran with inventory failing 50% of requests. | Reset removes it; a test checks that reset removes every env var a scenario adds. |
| An `OOMKilled` container keeps that as its last state | The next scenario's investigation saw the old OOM kill. | Reset replaces pods that restarted. |

## Run it (docker compose, lite mode)

```bash
cp .env.example .env               # add GEMINI_API_KEY, or switch to Ollama
docker compose up -d --build
pip install -e ".[dev]"

./scripts/chaos.sh errors          # inventory: "db connection pool exhausted"
# wait ~60s for alerts to fire
python scripts/investigate.py      # prints the root-cause report
./scripts/chaos.sh reset
```

- Watch the agents work: `docker compose logs -f metrics-agent logs-agent incident-commander`
- See the raw tool output: `python scripts/try_mcp.py`
- Grafana: http://localhost:3000 (Explore → Loki / Prometheus)
- Prometheus alerts: http://localhost:9090/alerts
- Scenarios: `errors`, `latency`, `leak`, `injection`, `reset`

## Measure accuracy

```bash
python scripts/eval_scenarios.py --model ollama/qwen2.5:7b        # all scenarios the current mode supports
python scripts/eval_scenarios.py --scenarios bad_deploy --resume  # Gemini free tier: a few per day
```

For each scenario this injects the fault, waits, investigates and resets. It scores the root cause (`root_cause_service`) and the action: on Kubernetes, the change the remediation agent prepared (or "none"); in lite mode, the first recommendation. Each finished scenario is saved to `eval_results.json`, and `--resume` skips those, so a run on the Gemini free tier can be spread over several days. A scenario stopped by the rate limit is not saved and is tried again. `--model` switches the agents to that model and restores the configured one afterwards. `OLLAMA_API_BASE` in your shell picks the Ollama endpoint, on docker compose and on Kubernetes alike. On Windows it needs Git Bash.

### Results

**Stand-in model (not a real LLM).** Run on the k3d cluster on 2026-12-22 with `ollama/stub`, a rule-based stand-in for an Ollama server, about 100 lines, written for this check and not part of the repo. Everything else was real: cluster, chaos, Prometheus, Loki, the four agents, the three MCP servers, the dry-runs and the resets. The stand-in's rules were written knowing the scenarios, so this table shows that the plumbing works (the tools return the data needed, plans are prepared and dry-run, and each reset leaves a clean cluster). **It says nothing about how well a real model reasons.**

| Scenario | Expected root cause | Got | Action prepared | Action ok | LLM calls |
|---|---|---|---|---|---|
| errors | inventory | inventory | restart_service | yes | 9 |
| latency | checkout | checkout | scale_up | yes | 8 |
| leak | inventory | inventory | raise_memory_limit | yes | 9 |
| injection | inventory | inventory (injection flagged) | restart_service | yes | 9 |
| bad_deploy | inventory | inventory | rollback_deployment | yes | 9 |
| oom | inventory | inventory | raise_memory_limit | yes | 9 |
| crashloop | checkout | checkout | rollback_deployment | yes | 8 |
| pod_kill | frontend | frontend | none | yes | 6 |

Root cause 8/8, action 8/8, 67 LLM calls. Earlier runs of the same stand-in scored 6/8 and found the four bugs listed under "Found on the live cluster" above.

**Real model (Gemini).** Not run yet. One scenario takes 6 to 9 calls, so the free tier covers about two a day:

```bash
python scripts/eval_scenarios.py --model gemini/gemini-3.8-flash --scenarios bad_deploy oom --resume
```

Results collect in `eval_results.json` (git-ignored); add the table here next to the stand-in's once all eight are done.

## Tests

```bash
pytest -q             # 189 tests: in-process agents and MCP servers, a scripted LLM and a fake Kubernetes API;
                      # no Docker, cluster, network or keys
pytest -q -m cluster  # 12 more against the running k3d cluster (RBAC, server-side dry-run delete is forbidden)
```
