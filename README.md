# OpsMesh: governed AI agents for cloud incident response

A team of AI agents investigates production incidents and proposes or applies fixes. They talk to each other over **A2A** and use tools over **MCP**, and every action passes through a **governance gateway** (policy-as-code, human approvals, blast-radius limits, tamper-evident audit).

- MCP spec **2026-07-28** (stateless core) using the `mcp` Python SDK 2.4
- A2A **v1.x** using `a2a-sdk` 1.4

## Roadmap

| Phase | What gets built | Status |
|---|---|---|
| **1. Foundation** | ShopLite demo app with chaos endpoints, Prometheus + Loki + Grafana, read-only `metrics-mcp` and `logs-mcp` | ✅ done |
| 2. Agents over A2A | Incident Commander, Metrics agent and Logs agent as A2A servers with Agent Cards; LLM reasoning (LangGraph or ADK); root-cause report | next |
| 3. Kubernetes + actions | Move ShopLite to k3d; `k8s-mcp` (restart, rollback, scale) with dry-run; `deploy-mcp` (GitHub commits/deploys); Remediation agent | |
| 4. Governance gateway | MCP + A2A proxy, OPA/Rego policies with risk tiers, per-agent OAuth scopes, blast-radius limits, budgets, kill switch | |
| 5. Humans + audit | Slack/Discord approvals, hash-chained audit log, OpenTelemetry traces, Next.js incident dashboard | |
| 6. Prove it | Chaos scenarios + OWASP agentic red-team suite in CI, governance on/off scorecard, demo video | |

## Phase 1 architecture

```
 loadgen ──► frontend ──► checkout ──► inventory      (ShopLite, chaos via POST /chaos)
                │            │             │
        /metrics│     logs push to Loki    │
                ▼                          ▼
           Prometheus (+alert rules)     Loki ──── Grafana :3000
                │                          │
         metrics-mcp :8101           logs-mcp :8102     ◄── agents (Phase 2)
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

## Run it

```bash
docker compose up -d --build
./scripts/chaos.sh errors          # inventory: "db connection pool exhausted"
# wait ~60s for alerts to fire
pip install -e ".[dev]"
python scripts/try_mcp.py          # see what an agent would see
./scripts/chaos.sh reset
```

- Grafana: http://localhost:3000 (Explore → Loki / Prometheus)
- Prometheus alerts: http://localhost:9090/alerts
- Scenarios: `errors`, `latency`, `leak`, `injection`, `reset`

## Tests

```bash
pytest -q     # 17 tests, in-process MCP servers with fake backends, no Docker needed
```
