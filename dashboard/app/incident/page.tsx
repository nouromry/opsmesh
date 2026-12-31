"use client";

import Link from "next/link";

import DecisionTable from "@/components/DecisionTable";
import { ApprovalOutcome, Diff, External, Loading, Pill } from "@/components/Ui";
import { useApi, useQueryParam } from "@/lib/api";
import { approvalStatus, duration, incidentStatus, riskStatus, traceUrl, when } from "@/lib/format";
import type { IncidentDetail, Overview } from "@/lib/types";

export default function IncidentPage() {
  const id = useQueryParam("id");
  const detail = useApi<IncidentDetail>(id ? `incidents/${encodeURIComponent(id)}` : null, 10000);
  const overview = useApi<Overview>("overview");
  if (id === null) return <p className="error">No incident given (?id=…).</p>;
  const d = detail.data;
  if (!d) return <Loading error={detail.error} />;
  const r = d.report;
  const traceBase = overview.data?.trace_ui_url;

  return (
    <>
      <div className="page-head">
        <h1>
          Incident <code>{d.incident.id}</code>
        </h1>
        <Pill status={incidentStatus(d.incident.status)}>{d.incident.status}</Pill>
        <span className="spacer" />
        {d.trace_ids.map((t) => (
          <External key={t} href={traceUrl(traceBase, t)}>
            Trace {t.slice(0, 8)}
          </External>
        ))}
      </div>
      <p className="muted">
        Started {when(d.incident.started_at)}
        {d.incident.started_by ? ` by ${d.incident.started_by}` : ""}
        {d.incident.finished_at ? `, report at ${when(d.incident.finished_at)}` : ""}
      </p>

      {r && r.status === "reported" ? (
        <section className="card">
          <h2>Report</h2>
          <p className="note">{d.report_source}</p>
          <p className="lead">{r.summary}</p>
          <dl className="facts">
            <dt>Root cause service</dt>
            <dd>{r.root_cause_service ?? "not determined"}</dd>
            <dt>Root cause</dt>
            <dd>{r.root_cause}</dd>
            <dt>Confidence</dt>
            <dd>{r.confidence !== undefined ? `${Math.round(r.confidence * 100)}%` : "—"}</dd>
            <dt>Impacted</dt>
            <dd>{r.impacted_services?.join(", ") || "none identified"}</dd>
            <dt>Cost</dt>
            <dd>
              {r.stats
                ? `${r.stats.llm_calls} LLM calls, ${r.stats.tool_calls} tool calls, ${r.stats.tokens.toLocaleString()} tokens, ${duration(r.stats.duration_s)}, model ${r.stats.model}`
                : "—"}
            </dd>
          </dl>
          <div className="cols">
            <div>
              <h3>Evidence</h3>
              <ul>
                {(r.evidence ?? []).map((e, i) => (
                  <li key={i}>
                    {e.finding} <span className="muted">({e.source_agent}, {e.tool})</span>
                  </li>
                ))}
                {!r.evidence?.length ? <li className="muted">none</li> : null}
              </ul>
            </div>
            <div>
              <h3>Timeline</h3>
              <ul>
                {(r.timeline ?? []).map((t, i) => (
                  <li key={i}>
                    {t.time ? <code>{t.time}</code> : null} {t.event}
                  </li>
                ))}
                {!r.timeline?.length ? <li className="muted">not established</li> : null}
              </ul>
            </div>
          </div>
          {r.recommended_actions?.length ? (
            <>
              <h3>Recommended actions (proposals only)</h3>
              <ul>
                {r.recommended_actions.map((a, i) => (
                  <li key={i}>
                    {a.action} on <code>{a.target}</code> <Pill status={riskStatus(a.risk)}>{a.risk}</Pill>
                  </li>
                ))}
              </ul>
            </>
          ) : null}
        </section>
      ) : r ? (
        <section className="card">
          <h2>Investigation failed</h2>
          <p>
            <Pill status="critical">{r.error ?? "error"}</Pill> {r.message}
          </p>
        </section>
      ) : (
        <section className="card">
          <p className="muted">No report yet: the investigation is running, or its answer was not a readable report.</p>
        </section>
      )}

      <section className="card">
        <h2>Approvals</h2>
        {d.approvals.length ? (
          d.approvals.map((a) => (
            <article key={a.id} className="approval">
              <header>
                <Link href={`/approvals/?id=${encodeURIComponent(a.id)}`}><code>{a.id}</code></Link>
                <Pill status={approvalStatus(a.status)}>{a.status}</Pill>
                <Pill status={riskStatus(a.risk)}>{a.risk} risk</Pill>
                <span>
                  <code>{a.tool}</code> requested by {a.requested_by}
                </span>
              </header>
              <Diff lines={a.diff} />
              <ApprovalOutcome a={a} />
            </article>
          ))
        ) : (
          <p className="muted">No change was held for approval.</p>
        )}
      </section>

      <section className="card">
        <h2>Gateway decisions for this incident</h2>
        <DecisionTable rows={d.decisions.slice().reverse()} traceBase={traceBase} />
      </section>
    </>
  );
}
