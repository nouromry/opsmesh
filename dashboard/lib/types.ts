// Shapes of the gateway's read-only API (gateway/dashboard.py).

export type Status = "good" | "warning" | "serious" | "critical" | "neutral";

export interface AuditSummary {
  ok: boolean;
  lines: number;
  last_seq: number;
  verified_seq: number;
  checkpoints: number;
  unsigned_tail: number;
  last_checkpoint: { seq: number; hash: string; time: string } | null;
  problems: { line: number | null; seq: number | null; kind: string; detail: string }[];
  checked_at: string;
}

export interface Overview {
  time: string;
  governance_mode: "enforce" | "monitor" | "off";
  policy_version: string;
  kill_switch: { mode: "off" | "read-only" | "stop"; api: string; file: string };
  separation_of_duties: { enabled: boolean; source: string; risks: string[] | null };
  relay_max_per_hour: number | null;
  pending_approvals: number;
  alerts: number;
  audit: AuditSummary;
  trace_ui_url: string;
}

export interface IncidentRow {
  id: string;
  status: string;
  started_by: string | null;
  started_at: string | null;
  finished_at: string | null;
  root_cause_service: string | null;
  root_cause: string | null;
  confidence: number | null;
  model: string | null;
  llm_calls: number | null;
  tool_calls: number | null;
  tokens: number | null;
  duration_s: number | null;
  error: string | null;
  decisions: number;
  denied: number;
  approvals: { id: string; status: string; risk: string; tool: string }[];
  trace_id: string | null;
}

export interface DiffLine {
  field?: string;
  before?: unknown;
  after?: unknown;
}

export interface Approval {
  id: string;
  status: string;
  incident_id: string | null;
  requested_by: string;
  route: string;
  tool: string;
  args: Record<string, unknown>;
  args_hash: string;
  diff: DiffLine[];
  risk: string;
  reasons: string[];
  created_at: string;
  expires_at: string;
  decided_by: string | null;
  decided_at: string | null;
  message: string;
  result: Record<string, unknown> | null;
  started_by: string | null;
  approved_via: string | null;
  decided_by_name: string | null;
  review_hash: string;
  trace_id: string | null;
}

export interface DecisionRecord {
  seq: number;
  time: string;
  event: string;
  incident_id: string | null;
  agent: string | null;
  principal: string;
  route: string;
  method: string | null;
  tool: string | null;
  args: Record<string, unknown> | null;
  decision: string;
  reasons: string[];
  risk: string;
  blocked: boolean;
  forwarded: boolean;
  status: number;
  approval_id?: string;
  trace_id?: string;
  alert?: string;
  [key: string]: unknown;
}

export interface Report {
  status: string;
  summary?: string;
  root_cause_service?: string | null;
  root_cause?: string;
  confidence?: number;
  evidence?: { finding: string; source_agent: string; tool: string }[];
  impacted_services?: string[];
  timeline?: { time?: string | null; event: string }[];
  recommended_actions?: { action: string; target: string; risk: string }[];
  open_questions?: string[];
  stats?: { model: string; llm_calls: number; tool_calls: number; tokens: number; duration_s: number };
  action_plan?: { status: string; action: string; target: string | null; reason: string; risk: string | null } | null;
  error?: string;
  message?: string;
}

export interface IncidentDetail {
  incident: IncidentRow;
  report: Report | null;
  report_source: string;
  decisions: DecisionRecord[];
  approvals: Approval[];
  trace_ids: string[];
}

export interface AlertItem {
  time: string | null;
  kind: string;
  message: string;
  incident_id: string | null;
  approval_id: string | null;
  seq: number | null;
}
