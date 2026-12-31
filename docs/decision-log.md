# Decision log format (v2)

v2 (Phase 5) adds a hash chain and signed checkpoints: `seq`, `prev_hash` and `hash` on every line,
the `alert` event and decision, and the `audit-checkpoints.jsonl` file. Everything else is as in v1.
v1 lines (Phase 4) may come before the first v2 line; they are not protected.

The governance gateway writes one JSON object per line to `decisions.jsonl` in its data directory
(`/data`: a PersistentVolumeClaim on Kubernetes, the `gateway-data` volume on docker compose) and
the same line to its stdout. It writes one line for every decision it makes: each MCP and A2A
request, token exchange, card fetch, approval, execution, kill-switch change and pin event.

The file is append-only: the gateway never rewrites or deletes a line. When it starts, it reads
the last 24 hours back to rebuild its budget and blast-radius counters, the kill switch and blocked
pins, and compares them with the copy in SQLite (`gateway.db`): if they differ, it writes an `alert`
line and keeps the stricter value. A damaged line is skipped with a warning when replaying.

Every line is also pushed to Loki (`{job="opsmesh-gateway", stream="decisions"}`, best effort), so
a copy lives outside the gateway's volume. The agents cannot read it: logs-mcp only selects
`{service="<shop service>"}`.

Read it through the gateway (needs a human credential):

```bash
python scripts/approve.py decisions --incident inc-20261223-101500-ab12   # GET /decisions?incident=...
kubectl --context k3d-opsmesh -n opsmesh logs deploy/gateway -c gateway   # the same lines, live
```

## Fields

Every line has these fields, in this order. New fields may be added before `prev_hash`; existing
ones keep their name and meaning while `v` is 2.

| Field | Type | Meaning |
|---|---|---|
| `v` | int | Format version, `2`. |
| `seq` | int | 1, 2, 3, ... with no gaps: the line's place in the chain. |
| `time` | string | UTC, ISO 8601 with milliseconds and `Z`. |
| `event` | string | `mcp`, `a2a`, `card`, `token`, `approval`, `execution`, `kill_switch`, `pin`, `admin`, `http`, `alert`, `relay`, `policy_setting`, `dashboard` (a refused read of `/api/*`; successful reads are not logged). |
| `incident_id` | string or null | From the `X-OpsMesh-Incident` header, checked against `_meta` / message metadata. |
| `agent` | string or null | The caller's name: an agent, a human, or `gateway` when the gateway acts itself. |
| `principal` | string | `agent`, `human`, `gateway` or `anonymous`. |
| `route` | string | `/mcp/metrics`, `/mcp/k8s`, `/a2a/remediation-agent`, `/approvals`, ... |
| `method` | string or null | MCP or A2A method (`tools/call`, `SendMessage`, ...), or the admin action. |
| `tool` | string or null | MCP tool name for `tools/call`. |
| `args` | object or null | Tool arguments, with secrets redacted (below). |
| `decision` | string | `allow`, `deny` or `require_approval`; `alert` on `alert` lines (not a decision: something a human must look at). |
| `reasons` | list of strings | Why, from the policy or the gateway's own checks. Sorted. |
| `risk` | string | `low`, `medium` or `high`. |
| `mode` | string | `GOVERNANCE_MODE` at the time: `enforce`, `monitor` or `off`. |
| `blocked` | bool | The request did not go through because of this decision. |
| `forwarded` | bool | The request reached the upstream MCP server or agent. |
| `status` | int | HTTP status the gateway answered with (202 for a request held for approval). |
| `policy_version` | string | `sha256:` of the policy files OPA loaded (`policies/*.rego`, `data.json`, tests excluded). |
| `decision_ms` | number or null | Time spent in the policy engine. |
| `latency_ms` | number | Time from request to answer, upstream included. |
| ... | | optional fields (below) |
| `prev_hash` | string | `hash` of the line before; `sha256:` + 64 zeros for seq 1. |
| `hash` | string | `sha256:` + hex SHA-256 of (the line without `hash`, as canonical JSON) followed by `prev_hash`. Last field. |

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
| `alert` (+ details) | `alert` | `counters_mismatch` (`differences`), `kill_switch_mismatch`, `approval_interrupted` (`approval_id`), `audit_chain_broken` (`problems`). |
| `trace_id` | `mcp`, `a2a`, `card`, `approval`, `execution` when the request carried a W3C trace context | 32 hex characters: the OpenTelemetry trace of the incident (Grafana links the Loki line to Jaeger). A correlation id, not evidence: the caller chose it, and a malformed one is left out. |

## Hash chain and checkpoints

Canonical JSON means keys sorted, no spaces (`separators=(",", ":")`), UTF-8 without `\u` escapes:
in Python, `json.dumps(line_without_hash, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
The hash is computed over the line exactly as stored, after redaction.

The chain catches an edited, removed, inserted or reordered line, but someone who rewrites the whole
file can recompute it. So the gateway signs **checkpoints** with its audit key (ES256, `audit.pem`,
made by `scripts/keys.py`, held by the gateway only and used for nothing else): every 100 lines
(`AUDIT_CHECKPOINT_EVERY`), when it starts and when it stops. One line each in
`audit-checkpoints.jsonl`, also printed to stdout, pushed to Loki (`stream="audit"`) and kept as the
last head in SQLite:

```json
{"type":"audit_checkpoint","seq":1200,"hash":"sha256:4be1...","time":"2026-12-31T10:20:00.000Z","sig":"eyJhbGciOiJFUzI1NiIs..."}
```

`sig` is a JWS (ES256, header `typ: opsmesh-audit-checkpoint+jwt`, `kid: audit`) over
`{iss: opsmesh-gateway-audit, seq, hash, time}`.

Verify with the public key (`.keys/audit/audit.pub.pem`):

```bash
python scripts/verify_audit.py --from-cluster                                  # or --from-compose, or --log FILE
python scripts/verify_audit.py --from-cluster --loki http://localhost:3100     # and against the copy in Loki
```

It reports the first broken line and exits 1. What each check catches:

| Tampering | Caught by |
|---|---|
| a line edited | its hash (and the next line's `prev_hash`) |
| a line removed or inserted, lines reordered | `seq` |
| the file rewritten with recomputed hashes | the signed checkpoints: their hash no longer matches |
| lines cut from the end | the last checkpoint (seq beyond the end of the log) |
| lines cut back **and** the checkpoint file cut back to match | the head kept in SQLite (the gateway raises `audit_chain_broken` on start), and `--loki` |

The gateway verifies the whole file when it starts and writes an `audit_chain_broken` alert if
anything is wrong. Limits: the lines after the last checkpoint are protected only by the chain and
the Loki copy until the next checkpoint; SQLite lives on the same volume as the log; and Loki is a
separate copy, not a write-once store.

## Redaction

`args` never holds a secret in clear text. A key that looks like a secret (`token`, `secret`,
`password`, `api_key`, `authorization`, `credential`, `cookie`, `private`, ...) has its value
replaced by `sha256:` and the first 12 hex digits of its hash. So `confirm_token` shows as a
fingerprint: two records with the same fingerprint used the same token. Values that look like
JWTs or API keys are replaced the same way wherever they appear.

## Example

```json
{"v":2,"seq":481,"time":"2026-12-23T10:16:02.118Z","event":"mcp","incident_id":"inc-20261223-101500-ab12","agent":"remediation-agent","principal":"agent","route":"/mcp/k8s","method":"tools/call","tool":"rollback_deployment","args":{"name":"inventory","namespace":"shop","confirm_token":"sha256:5f1c09ab32de"},"decision":"require_approval","reasons":["rollback_deployment changes the cluster: a human must approve it (risk high)"],"risk":"high","mode":"enforce","blocked":true,"forwarded":false,"status":202,"policy_version":"sha256:9a0c...","decision_ms":3.1,"latency_ms":4.0,"approval_id":"apr-3c9e51f0a7b2","requested_by":"remediation-agent","prev_hash":"sha256:0b7e...","hash":"sha256:c41d..."}
```
