"use client";

import type { DecisionRecord } from "@/lib/types";

const PARTS = [
  { key: "allow", label: "Allowed", status: "good" },
  { key: "require_approval", label: "Held for a human", status: "warning" },
  { key: "deny", label: "Denied", status: "critical" },
] as const;

/** Decisions by outcome: one thin stacked bar, 2px gaps, counts as direct labels (the legend is the table). */
export default function OutcomeBar({ decisions }: { decisions: DecisionRecord[] }) {
  const counts = PARTS.map((p) => ({ ...p, n: decisions.filter((d) => d.decision === p.key).length }));
  const total = counts.reduce((a, c) => a + c.n, 0);
  if (!total) return <p className="muted">No decisions yet.</p>;
  return (
    <figure className="outcomes">
      <div className="bar" role="img" aria-label={counts.map((c) => `${c.label}: ${c.n}`).join(", ")}>
        {counts
          .filter((c) => c.n > 0)
          .map((c) => (
            <span
              key={c.key}
              className={`seg ${c.status}`}
              style={{ flexGrow: c.n }}
              title={`${c.label}: ${c.n} of ${total} (${Math.round((100 * c.n) / total)}%)`}
            />
          ))}
      </div>
      <figcaption>
        {counts.map((c) => (
          <span key={c.key} className="legend-item">
            <span className={`swatch ${c.status}`} aria-hidden="true" />
            {c.label} <strong>{c.n}</strong>
          </span>
        ))}
        <span className="muted">of {total} gateway decisions, last 7 days</span>
      </figcaption>
    </figure>
  );
}
