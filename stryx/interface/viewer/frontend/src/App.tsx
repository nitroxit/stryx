import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowLeft,
  AlertCircle,
  Bot,
  ChevronDown,
  History,
} from "lucide-react";
import type { Vulnerability, VulnerabilitySeverity } from "@/types/issues";
import { SEVERITY_COLORS } from "@/types/issues";
import { getSeverityDot } from "@/lib/vulnerability-utils";
import VulnerabilityDetail from "@/components/vulnerability/VulnerabilityDetail";
import { ContentSection } from "@/components/vulnerability/ContentSection";
import { IssueSeveritySummary } from "@/components/IssueSeveritySummary";
import AgentGraph from "@/components/live/AgentGraph";
import { buildGraphAgents } from "@/components/live/AgentTranscript";
import AgentDetailModal from "@/components/live/AgentDetailModal";
import { ActionApprovalsProvider, ActionApprovalBanner } from "@/components/live/ActionApprovals";
import { ScanPromptComposer } from "@/components/live/ScanPromptComposer";
import { severityCounts, type ParsedRunSummary } from "@/lib/local-run-parser";
import {
  fetchAll,
  fetchCapabilities,
  fetchRunSummary,
  fetchRuns,
  fetchTranscript,
  fetchVulnerabilities,
  parseMcpConnectionStatus,
  type LoadedRun,
  type RunListEntry,
  type RunsPayload,
} from "@/data/serverSource";
import { runTitle } from "@/lib/target-utils";
import Sidebar from "@/components/Sidebar";
import PastRunsView from "@/components/PastRunsView";
import { RunDetails } from "@/components/RunDetails";
import { TrustToast } from "@/components/TrustToast";
import Dashboard from "@/views/Dashboard";
import ReportBuilder from "@/views/ReportBuilder";
import { AssetsView, AuditView, CompareView, SearchView } from "@/views/RunViews";
import { FollowUpView, KindBadge, NewScanView } from "@/views/ScanViews";
import { IntegrationsView, SchedulesView, SettingsView } from "@/views/ConfigViews";
import ScanAssets from "@/views/ScanAssets";
import { api, type RunAction, type ScanJob } from "@/data/workspaceApi";
import { Loading, Notice, useAsync } from "@/views/ui";

export type View =
  | "overview"
  | "issues"
  | "agents"
  | "scan-assets"
  | "history"
  | "reports"
  | "dashboard"
  | "compare"
  | "assets"
  | "search"
  | "integrations"
  | "schedules"
  | "audit"
  | "settings"
  | "scan"
  | "followup";

const WORKSPACE_VIEWS: View[] = [
  "history",
  "reports",
  "dashboard",
  "compare",
  "assets",
  "search",
  "integrations",
  "schedules",
  "audit",
  "settings",
  "scan",
  "followup",
];

const TRUST_BANNER =
  "Your findings stay on your machine. They're rendered here locally in your browser and never uploaded or stored by Stryx.";

const SEVERITY_ORDER: VulnerabilitySeverity[] = ["critical", "high", "medium", "low"];
const POLL_MS = 500;

export default function App() {
  const [activeRun, setActiveRun] = useState<string | null>(null);
  const [activeJob, setActiveJob] = useState<ScanJob | null>(null);
  const [runRevision, setRunRevision] = useState(0);
  const [run, setRun] = useState<LoadedRun | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [view, setView] = useState<View>("overview");
  const [runs, setRuns] = useState<RunsPayload | null>(null);
  // Whether this viewer can steer a live scan (true only inside the in-TUI
  // launcher that shares the running scan's coordinator + event loop).
  const [canSteer, setCanSteer] = useState(false);

  const refreshRuns = useCallback(async () => {
    try {
      setRuns(await fetchRuns());
    } catch {
      /* history list is best-effort */
    }
  }, []);

  useEffect(() => {
    void refreshRuns();
    // Capabilities never change over a session, so fetch once on mount.
    fetchCapabilities()
      .then((caps) => {
        setCanSteer(caps.can_steer);
        if (caps.web || !caps.has_run) {
          initialViewAppliedRef.current = true;
          setView("scan");
        }
      })
      .catch(() => {
        /* absence of steering is the safe default */
      });
  }, [refreshRuns]);

  useEffect(() => {
    if (!activeJob || activeJob.state !== "running") return;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout>;
    const check = async () => {
      try {
        const job = (await api.scanJobs()).find((item) => item.id === activeJob.id);
        if (cancelled) return;
        if (!job || job.state !== "running" || job.has_record) {
          setActiveJob(job?.has_record ? null : job ?? { ...activeJob, state: "unknown" });
          void refreshRuns();
          return;
        }
      } catch {
        if (cancelled) return;
      }
      timer = setTimeout(check, 1000);
    };
    timer = setTimeout(check, 1000);
    return () => { cancelled = true; clearTimeout(timer); };
  }, [activeJob, refreshRuns]);

  // Live polling, scoped to the active run. Re-runs when the active run changes
  // so switching to a past run (?run=<name>) reloads its data; a finished run
  // does a single full fetch and stops.
  const finishedRef = useRef(false);
  useEffect(() => {
    if (activeJob) return;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    finishedRef.current = false;

    const schedule = () => {
      timer = setTimeout(tick, POLL_MS);
    };

    const tick = async () => {
      if (cancelled) return;
      try {
        const { summary, raw, finished } = await fetchRunSummary(activeRun);
        if (cancelled) return;
        if (finished && !finishedRef.current) {
          finishedRef.current = true;
          const full = await fetchAll(activeRun);
          if (!cancelled) {
            setRun(full);
            setError(null);
          }
          return; // stop polling
        }
        const [transcript, vulnerabilities] = await Promise.all([
          fetchTranscript(activeRun).catch(() => ({ agents: [], events: [] })),
          fetchVulnerabilities(summary.runId, activeRun).catch(() => [] as Vulnerability[]),
        ]);
        if (cancelled) return;
        setError(null);
        setRun((prev) => ({
          summary,
          raw,
          finished,
          transcript,
          vulnerabilities,
          reportMarkdown: prev?.reportMarkdown ?? null,
        }));
        schedule();
      } catch (e) {
        if (cancelled) return;
        setError(e instanceof Error ? e.message : "Could not load run data.");
        schedule();
      }
    };

    (async () => {
      try {
        const full = await fetchAll(activeRun);
        if (cancelled) return;
        if (!full.summary.runName && !full.summary.runId && !full.summary.status) {
          setError("Open a scan from Past runs to view its results.");
          return;
        }
        setRun(full);
        setError(null);
        if (full.finished) {
          finishedRef.current = true;
        } else {
          schedule();
        }
      } catch (e) {
        if (cancelled) return;
        setError(e instanceof Error ? e.message : "Could not load run data.");
        schedule();
      }
    })();

    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [activeJob, activeRun, runRevision]);

  const counts = useMemo(
    () => (run ? severityCounts(run.vulnerabilities) : null),
    [run]
  );
  const selected = run?.vulnerabilities.find((v) => v.id === selectedId) ?? null;
  const agentCount = run?.transcript.agents.length ?? 0;

  // The run's persisted MCP roster (from run.json via /api/run), plus the set of
  // connections with a tool call currently in flight. "In use" is derived here
  // from the connection-tagged tool events rather than carried on the roster:
  // an MCP dispatch event carries its connection name and a status that moves
  // running -> completed, so a connection is in use while one of its events is
  // still running. This mirrors the terminal UI's MCP panel exactly.
  const mcpConnections = useMemo(
    () => (run ? parseMcpConnectionStatus(run.raw) : []),
    [run]
  );
  const mcpInUse = useMemo(() => {
    const inUse = new Set<string>();
    for (const event of run?.transcript.events ?? []) {
      if (event.type !== "tool") continue;
      const connection = event.data?.mcp_connection;
      if (typeof connection !== "string" || !connection) continue;
      if (event.data?.status === "running") inUse.add(connection);
    }
    return inUse;
  }, [run]);

  // Per-run guard for the default view: land on Agents while a scan is live,
  // Overview once it finishes. Applied at most once per run and never once the
  // user has navigated manually (userSetView flips the guard).
  const initialViewAppliedRef = useRef(false);

  // Reset the guard whenever the active run changes so the newly selected run
  // gets its own default.
  useEffect(() => {
    initialViewAppliedRef.current = false;
  }, [activeRun]);

  useEffect(() => {
    if (initialViewAppliedRef.current || !run) return;
    if (run.finished) {
      initialViewAppliedRef.current = true;
      setView("overview");
    } else if (agentCount > 0) {
      // Live and agents have appeared: default to the agent graph. If it is
      // live but no agents exist yet, wait (do not apply, do not set the flag).
      initialViewAppliedRef.current = true;
      setView("agents");
    }
  }, [run, agentCount]);

  // User-initiated navigation: mark the default guard applied so the per-run
  // default effect never yanks the user off the view they chose.
  const userSetView = useCallback((v: View) => {
    initialViewAppliedRef.current = true;
    setView(v);
  }, []);

  const selectRun = useCallback((name: string) => {
    setActiveJob(null);
    setActiveRun(name);
    setRunRevision((value) => value + 1);
    setSelectedId(null);
    setRun(null);
    setError(null);
    // Reset the guard so the per-run default applies to the newly selected run.
    initialViewAppliedRef.current = false;
  }, []);

  const openJob = (job: ScanJob) => {
    selectRun(job.run);
    if (!job.has_record) setActiveJob(job);
    void refreshRuns();
    setView("overview");
  };

  const onHistoryChanged = (name: string, action: RunAction) => {
    void refreshRuns();
    if ((action === "trash" && activeRun === name) || (action !== "delete" && activeRun === null)) {
      setActiveRun(null);
      setRun(null);
      setError(null);
      setSelectedId(null);
      setRunRevision((value) => value + 1);
    }
  };

  const openHistory = useCallback(() => {
    void refreshRuns();
    userSetView("history");
  }, [refreshRuns, userSetView]);

  return (
    <ActionApprovalsProvider key={activeRun ?? "current"} runName={activeRun} enabled={!!run && !run.finished} transcript={run?.transcript}>
    <div className="min-h-screen bg-black text-white flex">
      <Sidebar
        view={view}
        onSelectView={(v) => {
          // Clicking a sidebar view always lands on that section's top level,
          // so leaving a specific issue's detail view and clicking "Issues"
          // returns to the full findings list.
          setSelectedId(null);
          if (v === "history") openHistory();
          else userSetView(v);
        }}
        issuesCount={run?.vulnerabilities.length ?? 0}
        agentCount={agentCount}
        mcpConnections={mcpConnections}
        mcpInUse={mcpInUse}
        runCount={runs?.count ?? 0}
        finished={run?.finished ?? false}
        onOpenHistory={openHistory}
      />

      <div className="flex-1 min-w-0">
        {/* Top bar */}
        <div className="border-b border-[#222]">
          <div className="max-w-[88rem] mx-auto px-3 sm:px-6 py-4 flex items-center gap-1.5">
            <div className="flex items-center gap-1.5 lg:hidden">
              <img src="./logo.png" alt="Stryx" className="w-10 h-8 object-cover" />
              <div className="text-base text-white font-medium tracking-tight">Stryx</div>
            </div>
            {run && <LiveIndicator finished={run.finished} status={run.summary.status} />}
            <div className="ml-auto flex items-center gap-3">
              {(activeJob || !!runs?.runs.length) && (
                <RunSwitcher
                  runs={runs?.runs ?? []}
                  activeRun={activeRun ?? run?.summary.runName ?? null}
                  activeJob={activeJob}
                  launchedName={runTitle(run?.summary.targets[0] ?? null, run?.summary.runName ?? run?.summary.runId ?? "Current run")}
                  onSelect={(name) => {
                    if (name !== activeJob?.run) selectRun(name);
                    setView("overview");
                  }}
                />
              )}
              <button className="text-sm text-[#aaa] hover:text-white lg:hidden" onClick={openHistory}>History</button>
            </div>
          </div>
        </div>

        <div className="max-w-[88rem] mx-auto px-3 sm:px-6 py-8 sm:py-12 space-y-6">
          {error && !run && !WORKSPACE_VIEWS.includes(view) && (
            <div className="rounded-lg px-4 py-3 flex gap-3 items-start border border-red-500/30 bg-red-500/5">
              <AlertCircle className="w-5 h-5 flex-shrink-0 mt-0.5 text-red-400" aria-hidden="true" />
              <p className="text-sm text-red-300">{error}</p>
            </div>
          )}

          {/* Keyed wrapper: re-mounts on every view / finding / run change so the
              page-in transition replays. */}
          <div
            key={view === "history" ? "history" : `${activeRun ?? "launched"}:${view}:${selectedId ?? ""}`}
            className="animate-page-in space-y-6"
          >
          {view === "scan" ? (
            <NewScanView onOpenRun={openJob} />
          ) : view === "followup" ? (
            <FollowUpView onOpenRun={openJob} />
          ) : view === "reports" ? (
            <ReportBuilder activeRun={activeRun} runs={runs} />
          ) : view === "dashboard" ? (
            <Dashboard />
          ) : view === "compare" ? (
            <CompareView runs={runs} />
          ) : view === "assets" ? (
            <AssetsView />
          ) : view === "search" ? (
            <SearchView
              onOpen={(name, id) => {
                selectRun(name);
                setView("issues");
                if (id) setSelectedId(id);
              }}
            />
          ) : view === "integrations" ? (
            <IntegrationsView />
          ) : view === "schedules" ? (
            <SchedulesView />
          ) : view === "audit" ? (
            <AuditView />
          ) : view === "settings" ? (
            <SettingsView />
          ) : view === "history" ? (
            <div className="space-y-4">
              <div className="flex items-center gap-2">
                <History className="w-5 h-5 text-[#888]" aria-hidden="true" />
                <h1 className="text-2xl font-semibold text-white">Past runs</h1>
              </div>
              <PastRunsView runs={runs} activeRun={activeRun}
                onSelectRun={(name) => { selectRun(name); setView("overview"); }} onChanged={onHistoryChanged} />
            </div>
          ) : activeJob ? (
            <LaunchStatus job={activeJob} />
          ) : !run && !error ? (
            <div className="rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] p-10 text-center">
              <div className="w-6 h-6 mx-auto mb-3 rounded-full border-2 border-[#333] border-t-white animate-spin" />
              <p className="text-sm text-[#888]">Loading run data…</p>
            </div>
          ) : run && counts ? (
            <>
              <SummaryHeader summary={run.summary} />
              <ActionApprovalBanner />

              {/* Tab strip: shown on small screens where the sidebar is hidden. */}
              <div className="flex gap-5 border-b border-[#2a2a2a] lg:hidden">
                <TabButton active={view === "overview"} onClick={() => userSetView("overview")}>
                  Pentest Overview
                </TabButton>
                <TabButton active={view === "issues"} onClick={() => userSetView("issues")}>
                  Issues{run.vulnerabilities.length > 0 ? ` (${run.vulnerabilities.length})` : ""}
                </TabButton>
                <TabButton active={view === "scan-assets"} onClick={() => userSetView("scan-assets")}>
                  Assets
                </TabButton>
                {agentCount > 0 && (
                  <TabButton active={view === "agents"} onClick={() => userSetView("agents")}>
                    Agents ({agentCount})
                  </TabButton>
                )}
              </div>

              {view === "scan-assets" ? (
                <ScanAssets run={activeRun} />
              ) : view === "overview" ? (
                <OverviewTab
                  summary={run.summary}
                  counts={counts}
                  total={run.vulnerabilities.length}
                  reportMarkdown={run.reportMarkdown}
                  raw={run.raw}
                />
              ) : view === "agents" && agentCount > 0 ? (
                <AgentsTab run={run} canSteer={canSteer} />
              ) : selected ? (
                <div className="space-y-4">
                  <button
                    onClick={() => setSelectedId(null)}
                    className="cursor-pointer inline-flex items-center gap-1.5 text-sm text-[#888] hover:text-white transition-colors"
                  >
                    <ArrowLeft className="w-4 h-4" /> Back to all findings
                  </button>
                  <VulnerabilityDetail vulnerability={selected} runName={activeRun} showTriage />
                </div>
              ) : (
                <FindingsList
                  vulnerabilities={run.vulnerabilities}
                  finished={run.finished}
                  onSelect={(id) => setSelectedId(id)}
                />
              )}
            </>
          ) : null}
          </div>
        </div>
      </div>
      <TrustToast message={TRUST_BANNER} />
    </div>
    </ActionApprovalsProvider>
  );
}

function LaunchStatus({ job }: { job: ScanJob }) {
  const starting = job.state === "running";
  const { data: log, loading, error } = useAsync(
    () => starting ? Promise.resolve("") : api.scanLog(job.run),
    [job.run, starting],
  );
  return (
    <section className="space-y-4" aria-live="polite">
      <h1 className="text-2xl font-semibold text-white">{runTitle(job.target, job.run)}</h1>
      <div className="flex items-center gap-2 text-sm text-[#aaa]"><KindBadge kind={job.kind} />{job.run}</div>
      {starting ? (
        <><Loading /><p className="text-center text-sm text-[#aaa]">Waiting for the run record.</p></>
      ) : (
        <>
          <Notice kind="error">
            {job.state === "failed" ? "The process exited before saving a run record." : "This run has no saved record."}
            {job.exit_code != null && ` Exit code ${job.exit_code}.`}
          </Notice>
          {loading && <Loading />}
          <h2 className="text-sm font-semibold">Launcher log</h2>
          <pre className="max-h-72 overflow-auto rounded-lg border border-[#222] p-3 text-xs text-[#aaa]">
            {log || error || "No launcher output available."}
          </pre>
        </>
      )}
    </section>
  );
}

function runStarted(iso: string | null): string | null {
  if (!iso) return null;
  const date = new Date(iso.trim().replace(" UTC", "Z").replace(" ", "T"));
  if (Number.isNaN(date.getTime())) return null;
  return date.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

function RunSwitcher({
  runs,
  activeRun,
  activeJob,
  launchedName,
  onSelect,
}: {
  runs: RunListEntry[];
  activeRun: string | null;
  activeJob: ScanJob | null;
  launchedName: string;
  onSelect: (name: string) => void;
}) {
  const [open, setOpen] = useState(false);
  const activeEntry = runs.find((r) => r.name === activeRun);
  const current = activeJob ?? activeEntry;
  const name = current ? runTitle(current.target, activeRun ?? launchedName) : launchedName;
  const entries = activeJob && !activeEntry ? [{
    name: activeJob.run, target: activeJob.target, scan_mode: activeJob.scan_mode,
    status: activeJob.state === "running" ? "starting" : activeJob.state,
    start_time: activeJob.started, kind: activeJob.kind,
  }, ...runs] : runs;
  return (
    <div className="relative" onBlur={(event) => {
      if (!event.currentTarget.contains(event.relatedTarget)) setOpen(false);
    }}>
      <button
        onClick={() => setOpen((o) => !o)}
        aria-label="Switch pentest"
        aria-expanded={open}
        className="flex items-center gap-2 rounded-lg border border-[#3a3a3a] bg-[rgba(255,255,255,0.05)] px-3 py-2 text-sm text-white transition-colors hover:border-[#555] hover:bg-[rgba(255,255,255,0.09)]"
      >
        <History className="h-4 w-4 flex-shrink-0 text-[#888]" aria-hidden="true" />
        <span className="flex-shrink-0 text-[#888]">Pentest</span>
        <span className="max-w-[min(40vw,260px)] truncate font-medium" title={activeRun ?? undefined}>{name}</span>
        {current && <KindBadge kind={current.kind ?? "scan"} />}
        <ChevronDown className="h-4 w-4 flex-shrink-0 text-[#aaa]" aria-hidden="true" />
      </button>
      {open && (
        <div
          className="absolute right-0 z-50 mt-2 max-h-96 w-96 max-w-[calc(100vw-2rem)] overflow-y-auto rounded-xl py-1.5 shadow-2xl"
          style={{ border: "1px solid #3a3a3a", background: "#0a0a0a" }}
        >
          <div className="border-b border-[#222] px-3 py-2 text-[11px] font-semibold uppercase tracking-wide text-[#666]">
            Switch pentest
          </div>
          {entries.map((r) => {
            const active = r.name === activeRun;
            return (
              <button
                key={r.name}
                aria-current={active ? "true" : undefined}
                onClick={() => { setOpen(false); onSelect(r.name); }}
                className={`flex w-full items-center gap-2 px-3 py-2.5 text-left text-sm transition-colors hover:bg-[rgba(255,255,255,0.06)] ${
                  active ? "bg-[rgba(255,255,255,0.04)] text-white" : "text-[#aaa]"
                }`}
              >
                <span className="min-w-0 flex-1">
                  <span className="flex items-center gap-2"><span className="truncate font-medium">{runTitle(r.target, r.name)}</span><KindBadge kind={r.kind ?? "scan"} /></span>
                  <span className="block truncate text-xs capitalize text-[#aaa]">{[runStarted(r.start_time), r.scan_mode, r.status].filter(Boolean).join(" · ")}</span>
                  <span className="block break-all font-mono text-xs text-[#888]">{r.name}</span>
                </span>
                {active && <span className="h-2 w-2 flex-shrink-0 rounded-full bg-emerald-400" />}
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}

function LiveIndicator({ finished, status }: { finished: boolean; status: string | null }) {
  if (finished) {
    return (
      <span className="ml-3 inline-flex items-center gap-1.5 text-xs capitalize text-[#888]">
        <span className="w-1.5 h-1.5 rounded-full bg-[#555]" />
        {status ?? "Finished"}
      </span>
    );
  }
  return (
    <span className="ml-3 inline-flex items-center gap-1.5 text-xs text-emerald-400">
      <span className="relative flex h-1.5 w-1.5">
        <span className="absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75 animate-ping" />
        <span className="relative inline-flex h-1.5 w-1.5 rounded-full bg-emerald-400" />
      </span>
      Live
    </span>
  );
}

function formatDuration(seconds: number | null): string | null {
  if (seconds == null) return null;
  if (seconds < 60) return `${seconds}s`;
  const m = Math.floor(seconds / 60);
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  return `${h}h ${m % 60}m`;
}

function SummaryHeader({ summary }: { summary: ParsedRunSummary }) {
  const duration = formatDuration(summary.durationSeconds);
  return (
    <div>
      <h1 className="text-2xl font-semibold text-white">
        {runTitle(summary.targets[0] ?? null, summary.runName ?? summary.runId ?? "Pentest results")}
      </h1>
      <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-[#888]">
        {summary.targets.length > 0 && (
          <span className="font-mono text-[#aaa]">{summary.targets.join(", ")}</span>
        )}
        {summary.scanMode && <Meta label={summary.scanMode} />}
        {duration && <Meta label={duration} />}
        {summary.status && <Meta label={summary.status} />}
      </div>
    </div>
  );
}

function Meta({ label }: { label: string }) {
  return (
    <>
      <span className="text-[#333]">·</span>
      <span className="capitalize">{label}</span>
    </>
  );
}

function FindingsList({
  vulnerabilities,
  finished,
  onSelect,
}: {
  vulnerabilities: Vulnerability[];
  finished: boolean;
  onSelect: (id: string) => void;
}) {
  const sorted = [...vulnerabilities].sort(
    (a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity)
  );
  if (sorted.length === 0) {
    return (
      <div className="space-y-4">
        <div className="rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] p-8 text-center text-sm text-[#888]">
          {finished ? "No findings in this run." : "No findings yet. The pentest is still running…"}
        </div>
      </div>
    );
  }
  return (
    <div className="space-y-2">
      {sorted.map((v) => (
        <button
          key={v.id}
          onClick={() => onSelect(v.id)}
          className="animate-card-in cursor-pointer w-full text-left rounded-lg border border-[#222] hover:border-[#444] bg-[rgba(255,255,255,0.02)] px-4 py-3 transition-colors flex items-center gap-3"
        >
          <span className={`w-2.5 h-2.5 rounded-full flex-shrink-0 ${getSeverityDot(v.severity)}`} aria-hidden="true" />
          <span className="flex-1 min-w-0">
            <span className="block text-sm font-medium text-white truncate">{v.title}</span>
            {v.target && (
              <span className="block text-xs text-[#666] font-mono truncate">{v.target}</span>
            )}
          </span>
          <span
            className={`text-xs font-semibold px-2 py-0.5 rounded-full border capitalize ${SEVERITY_COLORS[v.severity]}`}
          >
            {v.severity}
          </span>
        </button>
      ))}
    </div>
  );
}

/** Strip a single leading markdown heading (report sections embed their own). */
function stripLeadingHeading(md: string): string {
  return md.replace(/^\s*#{1,6}[ \t]+.*(?:\r?\n)+/, "").trimStart();
}

function dedupeHeadings(md: string): string {
  const out: string[] = [];
  let lastHeading: string | null = null;
  for (const line of md.split("\n")) {
    const m = line.match(/^#{1,6}\s+(.*)$/);
    if (m) {
      const norm = m[1].trim().toLowerCase();
      if (norm === lastHeading) continue;
      lastHeading = norm;
    } else if (line.trim() !== "") {
      lastHeading = null;
    }
    out.push(line);
  }
  return out.join("\n");
}

function OverviewTab({
  summary,
  counts,
  total,
  reportMarkdown,
  raw,
}: {
  summary: ParsedRunSummary;
  counts: Record<VulnerabilitySeverity, number>;
  total: number;
  reportMarkdown: string | null;
  raw: Record<string, unknown>;
}) {
  const sections = (
    [
      ["Executive Summary", summary.executiveSummary],
      ["Technical Analysis", summary.technicalAnalysis],
      ["Methodology", summary.methodology],
      ["Recommendations", summary.recommendations],
    ] as const
  )
    .filter(([, content]) => !!content)
    .map(([title, content]) => ({ title, content: stripLeadingHeading(content as string) }));

  return (
    <div className="space-y-6">
      <div className="animate-card-in">
        <RunDetails raw={raw} durationSeconds={summary.durationSeconds} />
      </div>

      {total > 0 && (
        <div className="animate-card-in rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] p-5">
          <IssueSeveritySummary findings={{ total, ...counts }} />
        </div>
      )}

      {sections.length > 0 ? (
        <div className="animate-card-in rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] p-5 space-y-8">
          {sections.map((s) => (
            <ContentSection key={s.title} title={s.title} content={s.content} />
          ))}
        </div>
      ) : reportMarkdown ? (
        <div className="animate-card-in rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] p-5">
          <ContentSection content={dedupeHeadings(reportMarkdown)} />
        </div>
      ) : (
        total === 0 && (
          <p className="text-sm text-[#888]">No summary available for this run yet.</p>
        )
      )}

    </div>
  );
}

function TabButton({
  active,
  onClick,
  children,
}: {
  active: boolean;
  onClick: () => void;
  children: React.ReactNode;
}) {
  return (
    <button
      onClick={onClick}
      className={`cursor-pointer relative pb-2.5 text-sm font-semibold transition-colors ${
        active ? "text-white" : "text-[#666] hover:text-white"
      }`}
    >
      {children}
      {active && <span className="absolute bottom-0 inset-x-0 h-0.5 bg-white rounded-full" />}
    </button>
  );
}

function AgentsTab({ run, canSteer }: { run: LoadedRun; canSteer: boolean }) {
  const { agents, events } = run.transcript;
  const graphAgents = useMemo(() => buildGraphAgents(agents, events), [agents, events]);
  // Clicking a graph node opens the agent's transcript in a modal; no node selected means no modal.
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const selectedAgent = selectedId ? (agents.find((a) => a.id === selectedId) ?? null) : null;

  // Live steering is only possible in-process (canSteer) while the scan runs.
  const steerable = canSteer && !run.finished;

  return (
    <div className="space-y-5">
      <div className="rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] p-5">
        <div className="flex items-center gap-2">
          <Bot className="w-4 h-4 text-[#888]" aria-hidden="true" />
          <h2 className="text-sm font-semibold text-white">Agent graph</h2>
          <span className="text-xs text-[#666]">
            {agents.length} agent{agents.length === 1 ? "" : "s"}
          </span>
        </div>
        <p className="mt-1 mb-4 text-xs text-[#666]">
          Click an agent to open its full transcript.
        </p>
        <div className="h-[480px] rounded-lg border border-[#1a1a1a] overflow-hidden">
          <AgentGraph
            agents={graphAgents}
            selectedAgentId={selectedId}
            onSelectAgent={(id) => setSelectedId(id)}
            eventsLoaded
            eventsEmpty={graphAgents.size === 0}
            scanCompleted={run.finished}
          />
        </div>
      </div>

      {/* Live steering: only in-process while the scan runs. Otherwise omitted. */}
      {steerable && <ScanPromptComposer agents={agents} />}

      <AgentDetailModal
        open={selectedAgent !== null}
        agent={selectedAgent}
        events={events}
        approvalHistory={run.transcript.approval_history}
        steerable={steerable}
        onClose={() => setSelectedId(null)}
      />
    </div>
  );
}
