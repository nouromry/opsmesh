import { External, Pill } from "@/components/Ui";
import { decisionStatus, riskStatus, short, traceUrl, when } from "@/lib/format";
import type { DecisionRecord } from "@/lib/types";

export default function DecisionTable({ rows, traceBase }: { rows: DecisionRecord[]; traceBase?: string }) {
  if (!rows.length) return <p className="muted">No decisions match.</p>;
  return (
    <div className="scroll">
      <table>
        <thead>
          <tr>
            <th className="num">#</th>
            <th>Time</th>
            <th>Event</th>
            <th>Caller</th>
            <th>Tool / route</th>
            <th>Decision</th>
            <th>Risk</th>
            <th>Reasons</th>
            <th>Trace</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.seq}>
              <td className="num">{r.seq}</td>
              <td>{when(r.time)}</td>
              <td>{r.event}</td>
              <td>{r.agent ?? r.principal}</td>
              <td>
                <code>{r.tool ?? r.method ?? ""}</code>
                <div className="muted">{r.route}</div>
              </td>
              <td>
                <Pill status={decisionStatus(r.decision)}>{r.decision === "require_approval" ? "held" : r.decision}</Pill>
              </td>
              <td>
                <Pill status={riskStatus(r.risk)}>{r.risk}</Pill>
              </td>
              <td className="wrap">{short(r.reasons.join("; "), 140)}</td>
              <td>{r.trace_id ? <External href={traceUrl(traceBase, r.trace_id)}>{r.trace_id.slice(0, 8)}</External> : "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
