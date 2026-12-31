import type { Approval, DiffLine, Status } from "@/lib/types";
import { value, when } from "@/lib/format";

const ICON: Record<Status, string> = { good: "✓", warning: "▲", serious: "◆", critical: "✕", neutral: "○" };

/** A state: icon + label + tint. Never color alone. */
export function Pill({ status, children }: { status: Status; children: React.ReactNode }) {
  return (
    <span className={`pill ${status}`}>
      <span className="icon" aria-hidden="true">{ICON[status]}</span>
      {children}
    </span>
  );
}

export function Tile({ label, status, value, detail }: { label: string; status: Status; value: string; detail?: React.ReactNode }) {
  return (
    <div className={`tile ${status}`}>
      <div className="tile-label">{label}</div>
      <div className="tile-value">
        <span className="icon" aria-hidden="true">{ICON[status]}</span>
        {value}
      </div>
      {detail ? <div className="tile-detail">{detail}</div> : null}
    </div>
  );
}

export function Diff({ lines }: { lines: DiffLine[] }) {
  if (!lines.length) return <p className="muted">No change listed.</p>;
  return (
    <table className="diff">
      <thead>
        <tr>
          <th>Field</th>
          <th>Before</th>
          <th>After</th>
        </tr>
      </thead>
      <tbody>
        {lines.map((d, i) => (
          <tr key={i}>
            <td><code>{value(d.field)}</code></td>
            <td className="before"><code>{value(d.before)}</code></td>
            <td className="after"><code>{value(d.after)}</code></td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function Loading({ error }: { error: string | null }) {
  return error ? <p className="error">Could not load: {error}</p> : <p className="muted">Loading…</p>;
}

export function External({ href, children }: { href: string | null; children: React.ReactNode }) {
  return href ? (
    <a href={href} target="_blank" rel="noopener noreferrer">
      {children} <span aria-hidden="true">↗</span>
    </a>
  ) : null;
}

/** Who decided, and what came of it: the gateway's own message (executed, failed, unknown or the denial note). */
export function ApprovalOutcome({ a }: { a: Approval }) {
  if (!a.decided_by && !["expired", "unknown"].includes(a.status)) return null;
  const who = a.decided_by_name ?? a.decided_by;
  const outcome: Record<string, [Status, string]> = {
    executed: ["good", "Executed"],
    failed: ["critical", "Not executed"],
    unknown: ["critical", "Outcome unknown"],
    executing: ["warning", "Executing"],
    expired: ["neutral", "Expired"],
  };
  const [status, label] = outcome[a.status] ?? ["neutral", ""];
  return (
    <div className="outcome">
      {who ? (
        <p>
          {a.status === "denied" ? "Denied" : "Approved"} by <strong>{who}</strong>
          {a.approved_via ? ` via ${a.approved_via}` : ""} at {when(a.decided_at)}
          {a.status === "denied" && a.message ? `: ${a.message}` : "."}
        </p>
      ) : null}
      {label ? (
        <p>
          <Pill status={status}>{label}</Pill> {a.message}
        </p>
      ) : null}
    </div>
  );
}
