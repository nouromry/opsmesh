"use client";

import Link from "next/link";

import { ApprovalOutcome, Diff, External, Loading, Pill, Tile } from "@/components/Ui";
import { useApi, useQueryParam } from "@/lib/api";
import { approvalStatus, riskStatus, traceUrl, value, when } from "@/lib/format";
import type { AlertItem, Approval, Overview } from "@/lib/types";

export default function ApprovalsPage() {
  const focus = useQueryParam("id");
  const approvals = useApi<{ approvals: Approval[] }>("approvals", 5000);
  const alerts = useApi<{ alerts: AlertItem[] }>("alerts", 5000);
  const overview = useApi<Overview>("overview", 5000);
  const o = overview.data;

  const all = approvals.data?.approvals ?? [];
  const pending = all.filter((a) => a.status === "pending" || a.status === "executing");
  const focused = focus ? all.find((a) => a.id === focus) : undefined;
  const recent = all.filter((a) => !pending.includes(a) && a !== focused).slice(0, 10);

  return (
    <>
      <div className="page-head">
        <h1>Approvals</h1>
        <span className="muted live">● live</span>
      </div>
      {o ? (
        <section className="tiles" aria-label="Controls">
          <Tile
            label="Kill switch"
            status={o.kill_switch.mode === "off" ? "good" : o.kill_switch.mode === "read-only" ? "warning" : "critical"}
            value={o.kill_switch.mode}
            detail="set with scripts/approve.py kill-switch"
          />
          <Tile
            label="Separation of duties"
            status={o.separation_of_duties.enabled ? "good" : "warning"}
            value={o.separation_of_duties.enabled ? "On" : "Off (solo mode)"}
            detail="another person must approve a high-risk change"
          />
          <Tile label="Pending" status={pending.length ? "warning" : "good"} value={String(pending.length)} detail="decide in Slack or with scripts/approve.py" />
        </section>
      ) : null}

      {!approvals.data ? <Loading error={approvals.error} /> : null}
      {focused ? <ApprovalCard a={focused} traceBase={o?.trace_ui_url} highlight /> : null}
      {focus && approvals.data && !focused ? <p className="error">Approval {focus} was not found (or is older than a day).</p> : null}

      <section className="card">
        <h2>Waiting for a human</h2>
        {pending.length ? (
          pending.filter((a) => a !== focused).map((a) => <ApprovalCard key={a.id} a={a} traceBase={o?.trace_ui_url} />)
        ) : (
          <p className="muted">Nothing is waiting.</p>
        )}
      </section>

      <section className="card" id="alerts">
        <h2>Alerts</h2>
        {alerts.data ? (
          alerts.data.alerts.length ? (
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Kind</th>
                  <th>What happened</th>
                  <th>Incident</th>
                </tr>
              </thead>
              <tbody>
                {alerts.data.alerts.map((x, i) => (
                  <tr key={i}>
                    <td>{when(x.time)}</td>
                    <td>
                      <Pill status="critical">{x.kind}</Pill>
                    </td>
                    <td className="wrap">{x.message}</td>
                    <td>
                      {x.incident_id ? (
                        <Link href={`/incident/?id=${encodeURIComponent(x.incident_id)}`}><code>{x.incident_id}</code></Link>
                      ) : (
                        "—"
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <p>
              <Pill status="good">none</Pill>
            </p>
          )
        ) : (
          <Loading error={alerts.error} />
        )}
      </section>

      {recent.length ? (
        <section className="card">
          <h2>Recently decided</h2>
          {recent.map((a) => (
            <ApprovalCard key={a.id} a={a} traceBase={o?.trace_ui_url} compact />
          ))}
        </section>
      ) : null}
    </>
  );
}

function ApprovalCard({ a, traceBase, highlight, compact }: { a: Approval; traceBase?: string; highlight?: boolean; compact?: boolean }) {
  return (
    <article className={`approval${highlight ? " highlight" : ""}`}>
      <header>
        <code>{a.id}</code>
        <Pill status={approvalStatus(a.status)}>{a.status}</Pill>
        <Pill status={riskStatus(a.risk)}>{a.risk} risk</Pill>
        <span>
          <code>{a.tool}</code> on <code>{value(a.args.namespace ?? "shop")}/{value(a.args.name)}</code>
        </span>
        <span className="spacer" />
        <External href={traceUrl(traceBase, a.trace_id)}>Trace</External>
      </header>
      <p className="muted">
        Requested by {a.requested_by}
        {a.incident_id ? (
          <>
            {" "}for <Link href={`/incident/?id=${encodeURIComponent(a.incident_id)}`}><code>{a.incident_id}</code></Link>
          </>
        ) : null}
        {a.started_by ? `, incident started by ${a.started_by}` : ""} · created {when(a.created_at)} · expires {when(a.expires_at)}
      </p>
      {!compact ? (
        <>
          <Diff lines={a.diff} />
          <ul className="reasons">
            {a.reasons.map((r, i) => (
              <li key={i}>{r}</li>
            ))}
          </ul>
          <p className="muted">
            Review hash <code>{a.review_hash.slice(0, 23)}…</code>: Slack and the CLI approve exactly this change.
          </p>
        </>
      ) : null}
      <ApprovalOutcome a={a} />
    </article>
  );
}
