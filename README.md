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
| 3. Kubernetes + actions | Move ShopLite to k3d; `k8s-mcp` (restart, rollback, scale) with dry-run; `deploy-mcp` (GitHub commits/deploys); Remediation agent | next |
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

**Agents cannot change anything.** Recommended actions are proposals for a human.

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

## Run it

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
ollama pull qwen2.5:7b
python scripts/eval_scenarios.py --model ollama/qwen2.5:7b
```

For each scenario this injects the fault, waits, investigates and resets, then checks whether `root_cause_service` is right. It prints a table with the result and LLM calls per scenario. `--model` restarts the agents with that model and restores the configured one afterwards. On Windows it needs Git Bash.

## Tests

```bash
pytest -q     # in-process agents and MCP servers with a scripted LLM; no Docker, network or keys
```
