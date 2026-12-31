"use client";

import { useEffect, useState } from "react";

import DecisionTable from "@/components/DecisionTable";
import { Loading } from "@/components/Ui";
import { useApi } from "@/lib/api";
import type { DecisionRecord, Overview } from "@/lib/types";

const FIELDS = ["agent", "decision", "risk", "tool", "event"] as const;
type Filters = Partial<Record<(typeof FIELDS)[number] | "incident", string>>;

interface DecisionsAnswer {
  decisions: DecisionRecord[];
  total: number;
  facets: Record<(typeof FIELDS)[number], string[]>;
}

export default function DecisionsPage() {
  const [filters, setFilters] = useState<Filters | null>(null);
  useEffect(() => {
    const q = new URLSearchParams(window.location.search);
    setFilters(Object.fromEntries([...FIELDS, "incident"].flatMap((k) => (q.get(k) ? [[k, q.get(k) as string]] : []))));
  }, []);

  const query = filters ? new URLSearchParams({ ...filters, limit: "500" }).toString() : null;
  const answer = useApi<DecisionsAnswer>(query ? `decisions?${query}` : null, 10000);
  const overview = useApi<Overview>("overview");

  const set = (key: keyof Filters, value: string) => {
    const next = { ...filters, [key]: value || undefined };
    Object.keys(next).forEach((k) => next[k as keyof Filters] === undefined && delete next[k as keyof Filters]);
    setFilters(next);
    const qs = new URLSearchParams(next as Record<string, string>).toString();
    window.history.replaceState(null, "", window.location.pathname + (qs ? `?${qs}` : ""));
  };

  const facets = answer.data?.facets;
  return (
    <>
      <div className="page-head">
        <h1>Decision log</h1>
        {answer.data ? (
          <span className="muted">
            {answer.data.total} matching, newest first (showing up to 500)
          </span>
        ) : null}
      </div>
      <form className="filters" onSubmit={(e) => e.preventDefault()} aria-label="Filters">
        {FIELDS.map((f) => (
          <label key={f}>
            {f}
            <select value={filters?.[f] ?? ""} onChange={(e) => set(f, e.target.value)}>
              <option value="">any</option>
              {(facets?.[f] ?? (filters?.[f] ? [filters[f] as string] : [])).map((v) => (
                <option key={v} value={v}>
                  {v}
                </option>
              ))}
            </select>
          </label>
        ))}
        <label>
          incident
          <input
            value={filters?.incident ?? ""}
            placeholder="inc-…"
            onChange={(e) => set("incident", e.target.value.trim())}
            spellCheck={false}
          />
        </label>
        {filters && Object.keys(filters).length ? (
          <button type="button" className="link" onClick={clear}>
            Clear filters
          </button>
        ) : null}
      </form>
      <section className="card">
        {answer.data ? (
          <DecisionTable rows={answer.data.decisions} traceBase={overview.data?.trace_ui_url} />
        ) : (
          <Loading error={answer.error} />
        )}
      </section>
    </>
  );

  function clear() {
    setFilters({});
    window.history.replaceState(null, "", window.location.pathname);
  }
}
