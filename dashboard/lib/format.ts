import type { Status } from "./types";

export function when(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime())
    ? iso
    : d.toLocaleString("en-GB", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
}

export function duration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined) return "—";
  if (seconds < 60) return `${seconds.toFixed(0)} s`;
  return `${Math.floor(seconds / 60)} min ${Math.round(seconds % 60)} s`;
}

export function value(v: unknown): string {
  if (v === null || v === undefined) return "—";
  return typeof v === "string" ? v : JSON.stringify(v);
}

export function short(text: string | null | undefined, max = 120): string {
  if (!text) return "—";
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

/** Fixed status semantics: a state always shows an icon and a label, never color alone. */
export function decisionStatus(decision: string): Status {
  return decision === "allow" ? "good" : decision === "require_approval" ? "warning" : decision === "alert" ? "serious" : "critical";
}

export function approvalStatus(status: string): Status {
  switch (status) {
    case "executed":
      return "good";
    case "pending":
    case "executing":
      return "warning";
    case "denied":
    case "expired":
      return "neutral";
    default:
      return "critical"; // failed, unknown
  }
}

export function incidentStatus(status: string): Status {
  switch (status) {
    case "reported":
    case "change executed":
      return "good";
    case "awaiting approval":
    case "investigating":
      return "warning";
    case "failed":
      return "critical";
    default:
      return "neutral";
  }
}

export function riskStatus(risk: string | null | undefined): Status {
  return risk === "high" ? "critical" : risk === "medium" ? "serious" : risk === "low" ? "good" : "neutral";
}

export function traceUrl(base: string | undefined, traceId: string | null | undefined): string | null {
  return base && traceId && /^[0-9a-f]{32}$/.test(traceId) ? `${base.replace(/\/$/, "")}/trace/${traceId}` : null;
}
