"use client";

import { Loading, Pill, Tile } from "@/components/Ui";
import { useApi } from "@/lib/api";
import { when } from "@/lib/format";
import type { AuditSummary } from "@/lib/types";

export default function AuditPage() {
  const audit = useApi<AuditSummary>("audit", 10000);
  const a = audit.data;
  return (
    <>
      <div className="page-head">
        <h1>Audit chain</h1>
        {a ? <span className="muted">checked {when(a.checked_at)}</span> : null}
      </div>
      {!a ? (
        <Loading error={audit.error} />
      ) : (
        <>
          <section className="tiles" aria-label="Audit status">
            <Tile
              label="Chain"
              status={a.ok ? "good" : "critical"}
              value={a.ok ? "Intact" : "Broken"}
              detail={a.ok ? "every line chains to the one before" : a.problems[0]?.detail}
            />
            <Tile
              label="Signed up to"
              status={a.ok ? (a.unsigned_tail ? "warning" : "good") : "critical"}
              value={`#${a.verified_seq}`}
              detail={`of ${a.last_seq} lines; ${a.unsigned_tail} after the last checkpoint`}
            />
            <Tile
              label="Last checkpoint"
              status={a.last_checkpoint ? "good" : "warning"}
              value={a.last_checkpoint ? `#${a.last_checkpoint.seq}` : "none yet"}
              detail={a.last_checkpoint ? when(a.last_checkpoint.time) : "written every 100 lines and on shutdown"}
            />
            <Tile label="Checkpoints" status="neutral" value={String(a.checkpoints)} detail="signed ES256 with the audit key" />
          </section>

          {a.last_checkpoint ? (
            <section className="card">
              <h2>Last signed head</h2>
              <p>
                <code className="hash">{a.last_checkpoint.hash}</code>
              </p>
              <p className="muted">
                Anyone who rewrites the whole log cannot produce a valid checkpoint for it without the audit key, which
                only the gateway holds.
              </p>
            </section>
          ) : null}

          <section className="card">
            <h2>Problems</h2>
            {a.problems.length ? (
              <table>
                <thead>
                  <tr>
                    <th className="num">Line</th>
                    <th className="num">Seq</th>
                    <th>Kind</th>
                    <th>Detail</th>
                  </tr>
                </thead>
                <tbody>
                  {a.problems.map((p, i) => (
                    <tr key={i}>
                      <td className="num">{p.line ?? "—"}</td>
                      <td className="num">{p.seq ?? "—"}</td>
                      <td>
                        <Pill status={p.kind === "unsigned" ? "warning" : "critical"}>{p.kind}</Pill>
                      </td>
                      <td className="wrap">{p.detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <p>
                <Pill status="good">none</Pill> The gateway re-verifies the chain whenever the log changes.
              </p>
            )}
            <p className="muted">
              Independent check, with the Loki copy (catches a log cut back to an older checkpoint):{" "}
              <code>python scripts/verify_audit.py --from-cluster --loki</code>
            </p>
          </section>
        </>
      )}
    </>
  );
}
