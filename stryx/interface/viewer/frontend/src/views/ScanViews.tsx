import { useEffect, useMemo, useState } from "react";
import { ChevronDown, ChevronRight, Play, RotateCcw, Square } from "lucide-react";
import {
  api,
  type FollowUpScan,
  type RetestOutcome,
  type ScanJob,
} from "@/data/workspaceApi";
import { btnGhost, btnPrimary, card, Empty, Field, inputCls, Loading, Notice, PageHeader, SevPill, useAsync } from "./ui";

const SCAN_MODES = [
  ["quick", "Quick"],
  ["standard", "Standard"],
  ["deep", "Deep"],
] as const;

const OUTCOME_STYLE: Record<RetestOutcome, [string, string]> = {
  reproduced: ["Still vulnerable", "#f87171"],
  not_reproduced: ["Verified fixed", "#34d399"],
  inconclusive: ["Inconclusive", "#fbbf24"],
  pending: ["Pending", "#888"],
};

function Toggle({ checked, onChange, label, hint }: { checked: boolean; onChange: (v: boolean) => void; label: string; hint?: string }) {
  return (
    <button type="button" onClick={() => onChange(!checked)} className="flex w-full cursor-pointer items-start gap-3 text-left">
      <span className={`relative mt-0.5 inline-flex h-5 w-9 flex-shrink-0 rounded-full transition-colors ${checked ? "bg-emerald-500" : "bg-[#333]"}`}>
        <span className={`absolute top-0.5 h-4 w-4 rounded-full bg-white transition-transform ${checked ? "translate-x-4" : "translate-x-0.5"}`} />
      </span>
      <span>
        <span className="block text-sm font-medium text-white">{label}</span>
        {hint && <span className="mt-0.5 block text-xs text-[#888]">{hint}</span>}
      </span>
    </button>
  );
}

export function KindBadge({ kind }: { kind: "scan" | "retest" }) {
  return kind === "retest" ? (
    <span className="rounded border border-sky-500/40 bg-sky-500/10 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-sky-300">Retest</span>
  ) : (
    <span className="rounded border border-[#333] px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-[#888]">Scan</span>
  );
}

function stateColor(state: string): string {
  if (state === "running") return "#fbbf24";
  if (state === "completed") return "#34d399";
  if (state === "failed" || state === "interrupted" || state === "stopped") return "#f87171";
  return "#888";
}

function ModeSelect({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return (
    <Field label="Scan mode">
      <select className={inputCls} value={value} onChange={(e) => onChange(e.target.value)}>
        {SCAN_MODES.map(([id, label]) => (
          <option key={id} value={id}>{label}</option>
        ))}
      </select>
    </Field>
  );
}

export function JobsPanel({ onOpenRun, refreshKey, kind }: { onOpenRun: (run: string) => void; refreshKey: number; kind?: "scan" | "retest" }) {
  const [jobs, setJobs] = useState<ScanJob[] | null>(null);
  const [logRun, setLogRun] = useState<string | null>(null);
  const [log, setLog] = useState("");
  useEffect(() => {
    let live = true;
    const load = () => api.scanJobs().then((j) => live && setJobs(j)).catch(() => undefined);
    void load();
    const timer = setInterval(load, 5000);
    return () => {
      live = false;
      clearInterval(timer);
    };
  }, [refreshKey]);
  useEffect(() => {
    if (!logRun) return;
    let live = true;
    const load = () => api.scanLog(logRun).then((t) => live && setLog(t)).catch(() => undefined);
    void load();
    const timer = setInterval(load, 4000);
    return () => {
      live = false;
      clearInterval(timer);
    };
  }, [logRun]);
  const shown = (jobs ?? []).filter((j) => !kind || j.kind === kind);
  return (
    <div className={`${card} space-y-3`}>
      <h2 className="text-sm font-semibold text-white">{kind === "retest" ? "Launched retests" : "Launched scans"}</h2>
      {jobs === null && <Loading />}
      {jobs !== null && shown.length === 0 && <p className="text-sm text-[#666]">Nothing launched from this browser yet.</p>}
      {shown.map((j) => (
        <div key={j.id} className="space-y-2 border-t border-[#1a1a1a] pt-3 first:border-0 first:pt-0">
          <div className="flex flex-wrap items-center gap-3 text-sm">
            <KindBadge kind={j.kind} />
            <span className="min-w-0 flex-1 truncate text-white" title={j.run}>{j.target}</span>
            <span className="text-xs text-[#666]">{j.scan_mode}{j.references ? ` · ${j.references} finding${j.references === 1 ? "" : "s"} to re-test` : ""}</span>
            <span className="text-xs font-medium" style={{ color: stateColor(j.state) }}>{j.state}</span>
            <button className={btnGhost} onClick={() => setLogRun(logRun === j.run ? null : j.run)}>{logRun === j.run ? "Hide log" : "Log"}</button>
            {j.state === "running" && (
              <button className={btnGhost} onClick={() => void api.stopScan(j.id)}><Square className="h-3.5 w-3.5" />Stop</button>
            )}
            {j.state !== "failed" && <button className={btnGhost} onClick={() => onOpenRun(j.run)}>Open</button>}
          </div>
          {logRun === j.run && (
            <pre className="max-h-64 overflow-auto rounded-lg border border-[#222] bg-black p-3 font-mono text-[11px] leading-relaxed text-[#aaa]">{log || "No output yet."}</pre>
          )}
        </div>
      ))}
    </div>
  );
}

export function NewScanView({ onOpenRun }: { onOpenRun: (run: string) => void }) {
  const [target, setTarget] = useState("");
  const [mode, setMode] = useState("standard");
  const [instruction, setInstruction] = useState("");
  const [retest, setRetest] = useState(true);
  const [includeRetests, setIncludeRetests] = useState(true);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ kind: "ok" | "error"; text: string } | null>(null);
  const [refreshKey, setRefreshKey] = useState(0);
  const [debounced, setDebounced] = useState("");
  const hosts = useAsync(() => api.followUpHosts(), []);
  useEffect(() => {
    const t = setTimeout(() => setDebounced(target.trim()), 400);
    return () => clearTimeout(t);
  }, [target]);
  const refs = useAsync(
    () => (retest && debounced ? api.scanReferences(debounced, includeRetests) : Promise.resolve([])),
    [retest, debounced, includeRetests]
  );

  const start = async () => {
    setBusy(true);
    setMessage(null);
    try {
      const job = await api.startScan({ target: target.trim(), scanMode: mode, instruction, retestPrevious: retest, includeRetests });
      setMessage({ kind: "ok", text: `Started ${job.run}${job.references ? ` with ${job.references} earlier finding${job.references === 1 ? "" : "s"} to re-verify` : ""}.` });
      setRefreshKey((k) => k + 1);
    } catch (e) {
      setMessage({ kind: "error", text: `Could not start the scan (${(e as Error).message}).` });
    } finally {
      setBusy(false);
    }
  };

  const references = refs.data ?? [];
  return (
    <div className="space-y-6">
      <PageHeader title="New scan" subtitle="Start a headless Stryx scan from here. It runs on this machine with your configured model and Docker sandbox." />
      {message && <Notice kind={message.kind}>{message.text}</Notice>}
      <div className={`${card} space-y-4`}>
        <div className="grid gap-4 sm:grid-cols-[1fr_12rem]">
          <Field label="Target" hint="URL, domain, IP address, repository or local path. Only scan targets you are authorized to test.">
            <input className={inputCls} value={target} onChange={(e) => setTarget(e.target.value)} placeholder="https://app.example.com" list="stryx-known-hosts" />
            <datalist id="stryx-known-hosts">
              {hosts.data?.map((h) => <option key={h.target} value={h.target}>{h.name}</option>)}
            </datalist>
          </Field>
          <ModeSelect value={mode} onChange={setMode} />
        </div>
        <Field label="Instructions (optional)">
          <textarea className={`${inputCls} min-h-24`} value={instruction} onChange={(e) => setInstruction(e.target.value)} placeholder="Focus on authentication and the admin API" />
        </Field>
      </div>

      <div className={`${card} space-y-4`}>
        <Toggle
          checked={retest}
          onChange={setRetest}
          label="Retest previous findings"
          hint="The scan also re-verifies every open finding from earlier scans of this target and records the result. Findings are only marked remediated once a scan has actually re-tested them, never because a later scan missed them."
        />
        {retest && (
          <div className="space-y-3 border-t border-[#1a1a1a] pt-4">
            <label className="flex cursor-pointer items-center gap-2 text-sm text-[#ccc]">
              <input type="checkbox" checked={includeRetests} onChange={(e) => setIncludeRetests(e.target.checked)} />
              Include results of earlier retests as references
            </label>
            {!debounced ? (
              <p className="text-sm text-[#666]">Enter a target to see which findings will be re-verified.</p>
            ) : refs.loading ? (
              <Loading />
            ) : references.length === 0 ? (
              <p className="text-sm text-[#666]">No open findings from earlier scans of this target.</p>
            ) : (
              <div className="space-y-1.5">
                <p className="text-xs text-[#888]">{references.length} finding{references.length === 1 ? "" : "s"} will be re-verified:</p>
                <div className="max-h-64 space-y-1.5 overflow-auto">
                  {references.map((r) => (
                    <div key={r.label} className="flex items-center gap-3 text-sm">
                      <span className="w-12 font-mono text-xs text-[#666]">{r.label}</span>
                      <SevPill severity={r.severity} />
                      <span className="min-w-0 flex-1 truncate text-white">{r.title}</span>
                      <span className="hidden truncate font-mono text-xs text-[#666] sm:block">{r.run}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      <div className="flex justify-end">
        <button className={btnPrimary} onClick={() => void start()} disabled={busy || !target.trim()}>
          <Play className="h-4 w-4" />
          {busy ? "Starting..." : "Start scan"}
        </button>
      </div>

      <JobsPanel onOpenRun={onOpenRun} refreshKey={refreshKey} />
    </div>
  );
}

function ScanCard({
  scan,
  selected,
  onChange,
}: {
  scan: FollowUpScan;
  selected: Set<string>;
  onChange: (ids: Set<string>) => void;
}) {
  const [open, setOpen] = useState(false);
  const all = scan.findings.length > 0 && scan.findings.every((f) => selected.has(f.id));
  const toggle = (id: string) => {
    const next = new Set(selected);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    onChange(next);
  };
  return (
    <div className={`${card} space-y-3 !p-4`}>
      <div className="flex flex-wrap items-center gap-3">
        <button className="flex min-w-0 flex-1 cursor-pointer items-center gap-2 text-left" onClick={() => setOpen(!open)}>
          {open ? <ChevronDown className="h-4 w-4 text-[#888]" /> : <ChevronRight className="h-4 w-4 text-[#888]" />}
          <KindBadge kind={scan.kind} />
          <span className="truncate font-mono text-sm text-white">{scan.run}</span>
          <span className="text-xs text-[#666]">{scan.start_time?.slice(0, 16).replace("T", " ") ?? ""}</span>
        </button>
        <span className="text-xs text-[#888]">
          {scan.findings.length} finding{scan.findings.length === 1 ? "" : "s"}
          {selected.size > 0 && ` · ${selected.size} selected`}
        </span>
        <label className="flex cursor-pointer items-center gap-2 text-xs text-[#ccc]">
          <input
            type="checkbox"
            checked={all}
            disabled={scan.findings.length === 0}
            onChange={() => onChange(all ? new Set() : new Set(scan.findings.map((f) => f.id)))}
          />
          All in this scan
        </label>
      </div>
      {open && (
        <div className="space-y-3 border-t border-[#1a1a1a] pt-3">
          {scan.findings.length === 0 && <p className="text-sm text-[#666]">No findings in this scan.</p>}
          {scan.findings.map((f) => (
            <label key={f.id} className="flex cursor-pointer items-center gap-3 text-sm">
              <input type="checkbox" checked={selected.has(f.id)} onChange={() => toggle(f.id)} />
              <SevPill severity={f.severity} />
              <span className="min-w-0 flex-1 truncate text-white">{f.title}</span>
              <span className="hidden truncate font-mono text-xs text-[#666] md:block">{f.endpoint}</span>
              {f.triage !== "open" && <span className="text-xs text-[#888]">{f.triage.replace("_", " ")}</span>}
            </label>
          ))}
          {scan.outcomes.length > 0 && (
            <div className="space-y-1.5 border-t border-[#1a1a1a] pt-3">
              <p className="text-xs font-medium uppercase tracking-wide text-[#888]">Retest results</p>
              {scan.outcomes.map((o) => (
                <div key={o.label} className="flex items-center gap-3 text-sm" title={o.reason}>
                  <span className="w-12 font-mono text-xs text-[#666]">{o.label}</span>
                  <SevPill severity={o.severity} />
                  <span className="min-w-0 flex-1 truncate text-white">{o.title}</span>
                  <span className="text-xs font-medium" style={{ color: OUTCOME_STYLE[o.outcome][1] }}>{OUTCOME_STYLE[o.outcome][0]}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export function FollowUpView({ onOpenRun }: { onOpenRun: (run: string) => void }) {
  const hosts = useAsync(() => api.followUpHosts(), []);
  const [host, setHost] = useState<string | null>(null);
  const scans = useAsync(() => (host ? api.followUpScans(host) : Promise.resolve([])), [host]);
  const [selected, setSelected] = useState<Record<string, Set<string>>>({});
  const [mode, setMode] = useState("quick");
  const [instruction, setInstruction] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ kind: "ok" | "error"; text: string } | null>(null);
  const [refreshKey, setRefreshKey] = useState(0);
  const total = useMemo(() => Object.values(selected).reduce((n, s) => n + s.size, 0), [selected]);

  const pickHost = (target: string) => {
    setHost(host === target ? null : target);
    setSelected({});
    setMessage(null);
  };

  const start = async () => {
    if (!host) return;
    setBusy(true);
    setMessage(null);
    try {
      const selections = Object.entries(selected)
        .filter(([, ids]) => ids.size > 0)
        .map(([run, ids]) => ({ run, ids: [...ids] }));
      const job = await api.startRetest(host, selections, mode, instruction);
      setMessage({ kind: "ok", text: `Started retest ${job.run} for ${job.references} finding${job.references === 1 ? "" : "s"}.` });
      setSelected({});
      setRefreshKey((k) => k + 1);
    } catch (e) {
      setMessage({ kind: "error", text: `Could not start the retest (${(e as Error).message}).` });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Follow-up retests"
        subtitle="Pick a host, choose findings from its earlier scans and launch a retest that only re-validates those findings."
      />
      {message && <Notice kind={message.kind}>{message.text}</Notice>}
      <div className="grid gap-6 lg:grid-cols-[18rem_1fr]">
        <div className={`${card} h-fit space-y-1 !p-2`}>
          <p className="px-2 py-1.5 text-xs font-medium uppercase tracking-wide text-[#888]">Hosts</p>
          {hosts.loading && <Loading />}
          {!hosts.loading && !hosts.data?.length && <p className="px-2 py-2 text-sm text-[#666]">No scanned hosts yet.</p>}
          {hosts.data?.map((h) => (
            <button
              key={h.target}
              onClick={() => pickHost(h.target)}
              className={`w-full cursor-pointer rounded-lg px-2.5 py-2 text-left transition-colors ${host === h.target ? "bg-[rgba(255,255,255,0.08)]" : "hover:bg-[rgba(255,255,255,0.04)]"}`}
            >
              <span className="block truncate text-sm text-white">{h.name || h.target}</span>
              <span className="block truncate text-xs text-[#666]">{h.name ? `${h.target} · ` : ""}{h.runs} scan{h.runs === 1 ? "" : "s"}</span>
            </button>
          ))}
        </div>

        <div className="space-y-3">
          {!host && <Empty>Select a host to expand its previous scans.</Empty>}
          {host && scans.loading && <Loading />}
          {host && scans.error && <Notice kind="error">Could not load scans ({scans.error}).</Notice>}
          {host && scans.data?.map((s) => (
            <ScanCard
              key={s.run}
              scan={s}
              selected={selected[s.run] ?? new Set()}
              onChange={(ids) => setSelected({ ...selected, [s.run]: ids })}
            />
          ))}
          {host && (
            <div className={`${card} sticky bottom-4 space-y-4 border-[#333] bg-[#0a0a0a]`}>
              <div className="grid gap-4 sm:grid-cols-[12rem_1fr]">
                <ModeSelect value={mode} onChange={setMode} />
                <Field label="Notes for the retest (optional)">
                  <input className={inputCls} value={instruction} onChange={(e) => setInstruction(e.target.value)} placeholder="Use the staging credentials from the vault" />
                </Field>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <p className="text-sm text-[#888]">
                  {total} finding{total === 1 ? "" : "s"} selected. The retest only re-validates these and reports each as fixed, still vulnerable or could not test.
                </p>
                <button className={btnPrimary} onClick={() => void start()} disabled={busy || total === 0}>
                  <RotateCcw className="h-4 w-4" />
                  {busy ? "Starting..." : "Start retest"}
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
      <JobsPanel onOpenRun={onOpenRun} refreshKey={refreshKey} kind="retest" />
    </div>
  );
}
