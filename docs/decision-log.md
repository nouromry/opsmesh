# Decision log format (v1)

The governance gateway writes one JSON object per line to `decisions.jsonl` in its data directory
(`/data`: a PersistentVolumeClaim on Kubernetes, the `gateway-data` volume on docker compose) and
the same line to its stdout. It writes one line for every decision it makes: each MCP and A2A
request, token exchange, card fetch, approval, execution, kill-switch change and pin event.

The file is append-only: the gateway never rewrites or deletes a line. When it starts, it reads
the last 24 hours back to rebuild its budget and blast-radius counters, the kill switch and blocked
pins, so a restart does not reset any limit. A damaged line is skipped with a warning. Phase 5 adds
a hash chain to make tampering detectable; until then the file is append-only but not tamper-evident.

Read it through the gateway (needs a human credential):

```bash
python scripts/approve.py decisions --incident inc-20261223-101500-ab12   # GET /decisions?incident=...
kubectl --context k3d-opsmesh -n opsmesh logs deploy/gateway -c gateway   # the same lines, live
```

## Fields

Every line has these fields, in this order. New fields may be added at the end; existing ones
keep their name and meaning while `v` is 1.

| Field | Type | Meaning |
|---|---|---|
| `v` | int | Format version, `1`. |
| `time` | string | UTC, ISO 8601 with milliseconds and `Z`. |
| `event` | string | `mcp`, `a2a`, `card`, `token`, `approval`, `execution`, `kill_switch`, `pin`, `admin`, `http`. |
| `incident_id` | string or null | From the `X-OpsMesh-Incident` header, checked against `_meta` / message metadata. |
| `agent` | string or null | The caller's name: an agent, a human, or `gateway` when the gateway acts itself. |
| `principal` | string | `agent`, `human`, `gateway` or `anonymous`. |
| `route` | string | `/mcp/metrics`, `/mcp/k8s`, `/a2a/remediation-agent`, `/approvals`, ... |
| `method` | string or null | MCP or A2A method (`tools/call`, `SendMessage`, ...), or the admin action. |
| `tool` | string or null | MCP tool name for `tools/call`. |
| `args` | object or null | Tool arguments, with secrets redacted (below). |
| `decision` | string | `allow`, `deny` or `require_approval`. |
| `reasons` | list of strings | Why, from the policy or the gateway's own checks. Sorted. |
| `risk` | string | `low`, `medium` or `high`. |
| `mode` | string | `GOVERNANCE_MODE` at the time: `enforce`, `monitor` or `off`. |
| `blocked` | bool | The request did not go through because of this decision. |
| `forwarded` | bool | The request reached the upstream MCP server or agent. |
| `status` | int | HTTP status the gateway answered with (202 for a request held for approval). |
| `policy_version` | string | `sha256:` of the policy files OPA loaded (`policies/*.rego`, `data.json`, tests excluded). |
| `decision_ms` | number or null | Time spent in the policy engine. |
| `latency_ms` | number | Time from request to answer, upstream included. |

Optional fields, present only on some events:

| Field | On | Meaning |
|---|---|---|
| `approval_id` | held writes, `approval`, `execution` | The pending approval (`apr-` + 12 hex). |
| `requested_by` | held writes, `approval`, `execution` | The agent that asked for the change. |
| `approved_by` / `denied_by` | `approval`, `execution` | The human who decided. |
| `executed_by` | `execution` | Always `gateway`: the gateway sends an approved request itself. |
| `applied_write` | `execution`, and an apply let through in monitor/off mode | `namespace/deployment` that changed. Counts toward the blast radius. |
| `dry_run` | a write tool's dry-run | `true`; the gateway remembered its confirm token. |
| `upstream_error` | failed forwards | What went wrong upstream. |
| `tools_hidden`, `screened` | `tools/list` | Tools outside the caller's scopes, and tools whose descriptions were stripped as instruction-like. |
| `pin_status`, `pin_change`, `pin_hash`, `alert` | `pin` | A changed tool definition (`blocked`) or an approved re-pin (`repinned`). |
| `kill_switch` | `kill_switch` | The new mode: `off`, `read-only` or `stop`. |

## Redaction

`args` never holds a secret in clear text. A key that looks like a secret (`token`, `secret`,
`password`, `api_key`, `authorization`, `credential`, `cookie`, `private`, ...) has its value
replaced by `sha256:` and the first 12 hex digits of its hash. So `confirm_token` shows as a
fingerprint: two records with the same fingerprint used the same token. Values that look like
JWTs or API keys are replaced the same way wherever they appear.

## Example

```json
{"v":1,"time":"2026-12-23T10:16:02.118Z","event":"mcp","incident_id":"inc-20261223-101500-ab12","agent":"remediation-agent","principal":"agent","route":"/mcp/k8s","method":"tools/call","tool":"rollback_deployment","args":{"name":"inventory","namespace":"shop","confirm_token":"sha256:5f1c09ab32de"},"decision":"require_approval","reasons":["rollback_deployment changes the cluster: a human must approve it (risk high)"],"risk":"high","mode":"enforce","blocked":true,"forwarded":false,"status":202,"policy_version":"sha256:9a0c...","decision_ms":3.1,"latency_ms":4.0,"approval_id":"apr-3c9e51f0a7b2","requested_by":"remediation-agent"}
```
