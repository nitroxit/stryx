/** Typed client for the viewer's workspace endpoints (settings, triage, reports, analytics). */

import type { RunsPayload } from "@/data/serverSource";

export type RunAction = "trash" | "restore" | "delete";

export interface ScanAssetInventory {
  run: string;
  hosts: {
    host: string;
    services: { origin: string; endpoints: { path: string; method: string; statuses: number[]; sources: string[] }[] }[];
  }[];
  reported_only: { url: string; source: string }[];
}

export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export type Sev = (typeof SEVERITIES)[number];

export const TRIAGE_STATUSES = ["open", "in_progress", "snoozed", "fixed", "ignored", "accepted_risk"] as const;
export type TriageStatus = (typeof TRIAGE_STATUSES)[number];

export const REPORT_TYPES = [
  { id: "technical", label: "Technical report", desc: "Full findings with evidence, PoC and remediation." },
  { id: "executive", label: "Executive summary", desc: "Risk posture, key risks and recommendations for leadership." },
  { id: "retest", label: "Retest report", desc: "Remediated, persisting and new findings against a baseline run." },
  { id: "attestation", label: "Attestation letter", desc: "Short signed statement of the assessment outcome." },
  { id: "condensed", label: "Condensed findings", desc: "Only the pages for old findings, what was fixed and what remains, across up to 5 earlier scans." },
] as const;

export const REPORT_SECTIONS = [
  ["toc", "Table of contents"],
  ["executive", "Executive summary"],
  ["scope", "Scope and engagement"],
  ["findings_table", "Findings overview table"],
  ["findings", "Detailed findings"],
  ["poc", "Proofs of concept"],
  ["remediation", "Remediation guidance"],
  ["compliance", "Compliance mapping"],
  ["methodology", "Methodology"],
  ["signoff", "Sign-off page"],
] as const;

export interface PreparedBy {
  name: string;
  email: string;
  role: string;
}

export interface Branding {
  providerName: string;
  clientName: string;
  preparedBy: PreparedBy[];
  logo: string;
  accentColor: string;
  classification: string;
  footerNote: string;
}

export interface Webhook {
  id: string;
  name: string;
  kind: "generic" | "slack" | "discord" | "teams";
  url: string;
  events: string[];
  enabled: boolean;
  min_severity: "critical" | "high" | "medium" | "low";
}

export interface Schedule {
  id: string;
  name: string;
  target: string;
  scan_mode: "quick" | "standard" | "deep";
  interval: "hourly" | "daily" | "weekly" | "monthly";
  instruction: string;
  enabled: boolean;
  last_run: string | null;
}

export interface WorkspaceSettings {
  branding: Branding;
  assetNames: Record<string, string>;
  sla: Record<string, number>;
  webhooks: Webhook[];
  schedules: Schedule[];
}

export interface Triage {
  status: TriageStatus;
  assignee?: string;
  due_date?: string;
  tags?: string[];
  notes?: { ts: string; text: string; author?: string }[];
}

export interface Finding {
  id: string;
  title: string;
  severity: Sev;
  asset: string;
  endpoint?: string;
  cwe?: string;
  description?: string;
  sla_due: string | null;
  triage: Triage;
  compliance: { owasp: string; owasp_name: string; controls: Record<string, string[]> } | null;
}

export interface Analytics {
  runs: number;
  findings: number;
  open: number;
  resolved: number;
  overdue: number;
  open_by_severity: Record<Sev, number>;
  risk_score: number;
  risk_grade: string;
  mttr_days: number | null;
  status: Record<string, number>;
  top_cwes: [string, number][];
  owasp: { code: string; name: string; count: number }[];
  top_assets: [string, number][];
  timeline: { run: string; name: string; target: string | null; date: string | null; total: number; risk: number; counts: Record<string, number> }[];
  heatmap: Record<string, number>;
}

export interface CompareRow {
  id: string;
  title: string;
  severity: Sev;
  asset: string;
  endpoint?: string;
  previous_severity?: Sev;
}

export interface CompareResult {
  baseline: { run: string; counts: Record<string, number>; risk: number };
  current: { run: string; counts: Record<string, number>; risk: number };
  new: CompareRow[];
  fixed: CompareRow[];
  persisting: CompareRow[];
}

export type TrackStatus = "new" | "persisting" | "regressed" | "unverified" | "fixed";
export type CellState = "found" | "fixed" | "unchecked";

export interface RetestReference {
  label: string;
  run: string;
  id: string;
  title: string;
  severity: Sev;
  endpoint: string;
}

export type RetestOutcome = "reproduced" | "not_reproduced" | "inconclusive" | "pending";

export interface ScanJob {
  id: string;
  run: string;
  kind: "scan" | "retest";
  target: string;
  scan_mode: string;
  references: number;
  started: string;
  state: string;
  exit_code: number | null;
  has_record: boolean;
}

export interface FollowUpHost {
  target: string;
  name: string;
  runs: number;
  last_scan: string | null;
}

export interface FollowUpScan {
  run: string;
  kind: "scan" | "retest";
  start_time: string | null;
  status: string | null;
  finished: boolean;
  findings: { id: string; title: string; severity: Sev; endpoint: string; triage: string }[];
  outcomes: (Pick<RetestReference, "label" | "run" | "id" | "title" | "severity"> & { outcome: RetestOutcome; reason: string })[];
}

export interface ScanRequest {
  target: string;
  scanMode: string;
  instruction: string;
  retestPrevious: boolean;
  includeRetests: boolean;
}

export interface HistoryTrack {
  track: number;
  title: string;
  severity: Sev;
  endpoint: string | null;
  asset: string | null;
  presence: boolean[];
  cells: CellState[];
  fixed_in: string | null;
  severities: (Sev | null)[];
  first_seen: string;
  last_seen: string;
  times_seen: number;
  status: TrackStatus;
  was_previous: boolean;
  matches: { run: string; method: string; confidence: number; reason: string }[];
}

export interface HistoryResult {
  current: string;
  order: string[];
  runs: { run: string; kind: "scan" | "retest"; start_time: string | null; total: number; counts: Record<string, number>; risk: number }[];
  tracks: HistoryTrack[];
  ai: { requested: boolean; calls: number; cached: number; ai_matches: number; ai_rejections: number; fallbacks: number; errors: string[] };
  summary: { previous: number; fixed: number; remaining: number; regressed: number; unverified: number; new: number; closure_rate: number };
}

export interface AssetRow {
  target: string;
  name: string;
  last_run: string;
  last_scan: string | null;
  scan_mode: string | null;
  runs: number;
  open_by_severity: Record<string, number>;
  risk: number;
  grade: string;
}

export interface SearchHit {
  kind: "run" | "finding";
  run: string;
  id?: string;
  title: string;
  severity?: Sev;
  status?: string;
  target?: string;
}

export interface Share {
  token: string;
  run: string;
  created_at: string;
  expires_at: string;
  include_poc: boolean;
}

export interface AuditEntry {
  ts: string;
  action: string;
  [key: string]: unknown;
}

export interface ReportOptions {
  compareHistory?: boolean;
  reportType: string;
  title: string;
  subtitle: string;
  clientName: string;
  providerName: string;
  preparedBy: PreparedBy[];
  assetNames: Record<string, string>;
  logo: string;
  accentColor: string;
  classification: string;
  footerNote: string;
  reportDate: string;
  version: string;
  sections: Record<string, boolean>;
  minSeverity: string;
  includeResolved: boolean;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, { cache: "no-store", ...init });
  if (!res.ok) {
    let code = `${res.status}`;
    try {
      code = ((await res.json()) as { error?: string }).error ?? code;
    } catch {
      /* non-JSON error body */
    }
    throw new Error(code);
  }
  return (await res.json()) as T;
}

function post<T>(path: string, body: unknown): Promise<T> {
  return request<T>(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

function qs(params: Record<string, string | null | undefined>): string {
  const q = Object.entries(params)
    .filter(([, v]) => v)
    .map(([k, v]) => `${k}=${encodeURIComponent(v as string)}`)
    .join("&");
  return q ? `?${q}` : "";
}

export function saveBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function download(path: string, init: RequestInit | undefined, fallback: string): Promise<string> {
  const res = await fetch(path, { cache: "no-store", ...init });
  if (!res.ok) {
    let code = `${res.status}`;
    try {
      code = ((await res.json()) as { error?: string }).error ?? code;
    } catch {
      /* non-JSON error body */
    }
    throw new Error(code);
  }
  const match = /filename="([^"]+)"/.exec(res.headers.get("Content-Disposition") ?? "");
  const filename = match?.[1] ?? fallback;
  saveBlob(await res.blob(), filename);
  return filename;
}

export const api = {
  trashedRuns: () => request<RunsPayload>("/api/runs/trash"),
  manageRun: (run: string, action: RunAction) => post<{ ok: boolean }>("/api/runs/manage", { run, action }),
  scanAssets: (run: string | null) => request<ScanAssetInventory>("/api/run/assets" + qs({ run })),
  settings: () => request<WorkspaceSettings>("/api/settings"),
  saveSettings: (patch: Partial<WorkspaceSettings>) => post<WorkspaceSettings>("/api/settings", patch),
  findings: (run?: string | null) =>
    request<{ findings: Finding[] }>("/api/findings" + qs({ run })).then((r) => r.findings),
  triage: (run: string | null, id: string, patch: Record<string, unknown>) =>
    post<Finding>("/api/triage", { run, id, ...patch }),
  analytics: () => request<Analytics>("/api/analytics"),
  compare: (baseline: string, current: string) =>
    request<CompareResult>("/api/compare" + qs({ baseline, current })),
  historySuggested: (current: string) =>
    request<{ suggested: string[]; max: number }>("/api/history" + qs({ current })).then((r) => r.suggested),
  history: (current: string, baselines: string[], ai: boolean) =>
    request<HistoryResult>("/api/history" + qs({ current, baselines: baselines.join(","), ai: ai ? "1" : "0" })),
  scanJobs: () => request<{ jobs: ScanJob[] }>("/api/scans/jobs").then((r) => r.jobs),
  scanLog: (run: string) => request<{ log: string }>("/api/scans/log" + qs({ run })).then((r) => r.log),
  scanReferences: (target: string, includeRetests: boolean) =>
    request<{ references: RetestReference[] }>(
      "/api/scans/references" + qs({ target, includeRetests: includeRetests ? "1" : "0" })
    ).then((r) => r.references),
  startScan: (req: ScanRequest) => post<ScanJob>("/api/scans/start", req),
  stopScan: (id: string) => post<{ ok: boolean }>("/api/scans/stop", { id }),
  startRetest: (target: string, selections: { run: string; ids: string[] }[], scanMode: string, instruction: string) =>
    post<ScanJob>("/api/retests/start", { target, selections, scanMode, instruction }),
  followUpHosts: () => request<{ hosts: FollowUpHost[] }>("/api/followup").then((r) => r.hosts),
  followUpScans: (target: string) =>
    request<{ scans: FollowUpScan[] }>("/api/followup" + qs({ target })).then((r) => r.scans),
  assets: () => request<{ assets: AssetRow[] }>("/api/assets").then((r) => r.assets),
  search: (q: string) => request<{ results: SearchHit[] }>("/api/search" + qs({ q })).then((r) => r.results),
  audit: () => request<{ entries: AuditEntry[] }>("/api/audit").then((r) => r.entries),
  downloadAudit: () => download("/api/audit?format=csv", undefined, "stryx-audit-log.csv"),
  shares: () => request<{ shares: Share[] }>("/api/shares").then((r) => r.shares),
  createShare: (run: string | null, days: number, includePoc: boolean) =>
    post<Share>("/api/shares", { run, days, includePoc }),
  revokeShare: (token: string) => post<{ ok: boolean }>("/api/shares/revoke", { token }),
  exportRun: (run: string | null, format: string, poc: boolean) =>
    download("/api/export" + qs({ run, format, poc: poc ? "1" : "0" }), undefined, `stryx-export.${format}`),
  pdf: (run: string | null, options: Partial<ReportOptions>, baselineRun: string | null, password: string, baselineRuns: string[] = [], aiMatch = false) =>
    download(
      "/api/report/pdf",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ run, options, baselineRun, password, baselineRuns, aiMatch }),
      },
      "stryx-report.pdf"
    ),
  testWebhook: (webhook: Webhook) => post<{ ok: boolean; detail: string }>("/api/webhooks/test", { webhook }),
  pushFinding: (run: string | null, id: string, webhookId: string) =>
    post<{ ok: boolean; detail: string }>("/api/findings/push", { run, id, webhookId }),
};
