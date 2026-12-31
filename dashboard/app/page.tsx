"use client";

import Link from "next/link";

import OutcomeBar from "@/components/OutcomeBar";
import { Loading, Pill, Tile } from "@/components/Ui";
import { useApi } from "@/lib/api";
import { duration, incidentStatus, short, when } from "@/lib/format";
import type { DecisionRecord, IncidentRow, Overview } from "@/lib/types";

export default function OverviewPage() {
  const overview = useApi<Overview>("overview", 5000);
  const incidents = useApi<{ incidents: IncidentRow[] }>("incidents", 10000);
  const decisions = useApi<{ decisions: DecisionRecord[] }>("decisions?limit=2000", 15000);
  const o = overview.data;

  return (
    <>
      <div className="page-head">
        <h1>Overview</h1>
        {overview.refreshedAt ? <span className="muted live">● live, updated {when(o?.time)}</span> : null}
      </div>

      {o ? (
        <section className="tiles" aria-label="Status">
          <Tile
            label="Kill switch"
            status={o.kill_switch.mode === "off" ? "good" : o.kill_switch.mode === "read-only" ? "warning" : "critical"}
            value={o.kill_switch.mode === "off" ? "Off" : o.kill_switch.mode === "read-only" ? "Read-only" : "Stop"}
            detail={`API ${o.kill_switch.api}, file ${o.kill_switch.file}`}
          />
          <Tile
            label="Governance"
            status={o.governance_mode === "enforce" ? "good" : o.governance_mode === "monitor" ? "warning" : "critical"}
            value={o.governance_mode[0].toUpperCase() + o.governance_mode.slice(1)}
            detail={<>policy <code title={o.policy_version}>{o.policy_version.slice(0, 19)}</code></>}
          />
          <Tile
            label="Separation of duties"
            status={o.separation_of_duties.enabled ? "good" : "warning"}
            value={o.separation_of_duties.enabled ? "On" : "Off (solo mode)"}
            detail={o.separation_of_duties.enabled ? "another person must approve a high-risk change" : `solo mode (${o.separation_of_duties.source})`}
          />
          <Tile
            label="Pending approvals"
            status={o.pending_approvals ? "warning" : "good"}
            value={String(o.pending_approvals)}
            detail={<Link href="/approvals/">Review in Slack or the CLI</Link>}
          />
          <Tile
            label="Alerts"
            status={o.alerts ? "critical" : "good"}
            value={String(o.alerts)}
            detail={<Link href="/approvals/#alerts">See alerts</Link>}
          />
          <Tile
            label="Audit chain"
            status={o.audit.ok ? (o.audit.unsigned_tail ? "warning" : "good") : "critical"}
            value={o.audit.ok ? "Intact" : "Broken"}
            detail={<Link href="/audit/">{o.audit.ok ? `signed to #${o.audit.verified_seq} of ${o.audit.last_seq}` : o.audit.problems[0]?.detail}</Link>}
          />
        </section>
      ) : (
        <Loading error={overview.error} />
      )}

      <section className="card">
        <h2>Gateway decisions</h2>
        {decisions.data ? <OutcomeBar decisions={decisions.data.decisions} /> : <Loading error={decisions.error} />}
      </section>

      <section className="card">
        <h2>Incidents</h2>
        {incidents.data ? <IncidentTable rows={incidents.data.incidents} /> : <Loading error={incidents.error} />}
      </section>
    </>
  );
}

function IncidentTable({ rows }: { rows: IncidentRow[] }) {
  if (!rows.length) return <p className="muted">No incidents in the last 7 days. Start one with <code>python scripts/investigate.py</code>.</p>;
  return (
    <div className="scroll">
      <table>
        <thead>
          <tr>
            <th>Incident</th>
            <th>Status</th>
            <th>Root cause</th>
            <th>Model</th>
            <th className="num">LLM calls</th>
            <th className="num">Duration</th>
            <th>Started</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.id}>
              <td>
                <Link href={`/incident/?id=${encodeURIComponent(r.id)}`}><code>{r.id}</code></Link>
              </td>
              <td>
                <Pill status={incidentStatus(r.status)}>{r.status}</Pill>
              </td>
              <td className="wrap">
                {r.root_cause_service ? <strong>{r.root_cause_service}: </strong> : null}
                {r.error ? <span className="error">{r.error}</span> : short(r.root_cause, 90)}
              </td>
              <td><code>{r.model ?? "—"}</code></td>
              <td className="num">{r.llm_calls ?? "—"}</td>
              <td className="num">{duration(r.duration_s)}</td>
              <td>
                {when(r.started_at)}
                {r.started_by ? <div className="muted">by {r.started_by}</div> : null}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
