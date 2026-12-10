import { useState } from "react";
import { Download } from "lucide-react";
import { api, type CellState, type CompareRow, type HistoryResult, type TrackStatus } from "@/data/workspaceApi";
import type { RunsPayload } from "@/data/serverSource";
import { btnGhost, btnPrimary, card, Empty, inputCls, Loading, Notice, PageHeader, SevPill, Field, useAsync } from "./ui";

export function RunSelect({ runs, value, onChange, label }: { runs: RunsPayload | null; value: string; onChange: (v: string) => void; label: string }) {
  return (
    <Field label={label}>
      <select className={inputCls} value={value} onChange={(e) => onChange(e.target.value)}>
        <option value="">Select a run</option>
        {runs?.runs.map((r) => (
          <option key={r.name} value={r.name}>
            {r.name} {r.target ? `(${r.target})` : ""}
          </option>
        ))}
      </select>
    </Field>
  );
}

function Rows({ title, rows, tone }: { title: string; rows: CompareRow[]; tone: string }) {
  return (
    <div className={`${card} space-y-2`}>
      <h2 className="text-sm font-semibold" style={{ color: tone }}>
        {title} ({rows.length})
      </h2>
      {rows.length === 0 && <p className="text-sm text-[#666]">None.</p>}
      {rows.map((r) => (
        <div key={r.id} className="flex items-center gap-3 border-t border-[#1a1a1a] pt-2 text-sm first:border-0 first:pt-0">
          <SevPill severity={r.severity} />
          <span className="min-w-0 flex-1 truncate text-white">{r.title}</span>
          <span className="hidden truncate font-mono text-xs text-[#666] sm:block">{r.endpoint || r.asset}</span>
        </div>
      ))}
    </div>
  );
}

const MAX_BASELINES = 5;

export function BaselinePicker({ runs, current, value, onChange, ai, onAi }: {
  runs: RunsPayload | null;
  current: string;
  value: string[];
  onChange: (v: string[]) => void;
  ai: boolean;
  onAi: (v: boolean) => void;
}) {
  const options = runs?.runs.filter((r) => r.name !== current) ?? [];
  const toggle = (name: string) =>
    onChange(value.includes(name) ? value.filter((n) => n !== name) : value.length < MAX_BASELINES ? [...value, name] : value);
  const suggest = async () => onChange(await api.historySuggested(current));
  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between gap-3">
        <p className="text-xs font-medium text-[#888]">Earlier scans to compare against ({value.length}/{MAX_BASELINES})</p>
        <button className={btnGhost} onClick={() => void suggest()} disabled={!current}>Use latest of this target</button>
      </div>
      <div className="grid max-h-48 gap-1 overflow-auto sm:grid-cols-2">
        {options.map((r) => (
          <label key={r.name} className="flex cursor-pointer items-center gap-2 text-sm text-[#ccc]">
            <input type="checkbox" checked={value.includes(r.name)} disabled={!value.includes(r.name) && value.length >= MAX_BASELINES} onChange={() => toggle(r.name)} />
            <span className="truncate">{r.name} {r.target ? `(${r.target})` : ""}</span>
          </label>
        ))}
        {options.length === 0 && <p className="text-sm text-[#666]">No other runs available.</p>}
      </div>
      <label className="flex cursor-pointer items-center gap-2 text-sm text-[#ccc]">
        <input type="checkbox" checked={ai} onChange={(e) => onAi(e.target.checked)} />
        Validate matches with AI (uses your configured LLM; results are cached)
      </label>
    </div>
  );
}

const STATUS_TONE: Record<TrackStatus, string> = {
  new: "#f87171",
  persisting: "#fbbf24",
  regressed: "#fb923c",
  unverified: "#a3a3a3",
  fixed: "#34d399",
};

const STATUS_LABEL: Record<TrackStatus, string> = {
  new: "new",
  persisting: "persisting",
  regressed: "re-opened",
  unverified: "not retested",
  fixed: "remediated",
};

const CELL_MARK: Record<CellState, [string, string, string]> = {
  found: ["●", STATUS_TONE.persisting, "Found"],
  fixed: ["✓", STATUS_TONE.fixed, "Verified fixed by a retest"],
  unchecked: ["·", "#333", "Not reported or not checked"],
};

function HistoryGrid({ data }: { data: HistoryResult }) {
  const { summary: s, ai } = data;
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-4 text-center sm:grid-cols-6">
        {([["Previously found", s.previous, "#fff"], ["Verified fixed", s.fixed, STATUS_TONE.fixed], ["Remaining", s.remaining, STATUS_TONE.persisting], ["Not retested", s.unverified, STATUS_TONE.unverified], ["Re-opened", s.regressed, STATUS_TONE.regressed], ["New", s.new, STATUS_TONE.new]] as const).map(([label, n, tone]) => (
          <div key={label} className={card}><p className="text-3xl font-semibold" style={{ color: tone }}>{n}</p><p className="text-xs text-[#888]">{label}</p></div>
        ))}
      </div>
      <p className="text-sm text-[#888]">
        Closure rate {s.closure_rate}%. Findings are only marked remediated when a retest verified the fix; a finding a later scan simply did not report stays "not retested".
        {ai.requested && ` AI judged ${ai.calls} new, reused ${ai.cached} cached: ${ai.ai_matches} linked, ${ai.ai_rejections} rejected.`}
      </p>
      {ai.fallbacks > 0 && (
        <Notice kind="error">
          AI validation was unavailable for {ai.fallbacks} finding{ai.fallbacks === 1 ? "" : "s"}; similarity matching was used instead. {ai.errors[0] ?? ""}
        </Notice>
      )}
      <div className={`${card} overflow-x-auto`}>
        <table className="w-full text-left text-sm">
          <thead>
            <tr className="text-xs text-[#888]">
              <th className="pb-2 pr-3">Finding</th>
              {data.order.map((r) => {
                const kind = data.runs.find((x) => x.run === r)?.kind;
                return <th key={r} className="px-2 pb-2 text-center" title={r}>{r.length > 12 ? `${r.slice(0, 11)}…` : r}{kind === "retest" && <span className="ml-1 rounded bg-[#1f2937] px-1 text-[10px] text-sky-300">retest</span>}</th>;
              })}
              <th className="pb-2 pl-3">Status</th>
            </tr>
          </thead>
          <tbody>
            {data.tracks.map((t) => (
              <tr key={t.track} className="border-t border-[#1a1a1a]">
                <td className="max-w-xs py-2 pr-3">
                  <div className="flex items-center gap-2"><SevPill severity={t.severity} /><span className="truncate text-white" title={t.title}>{t.title}</span></div>
                </td>
                {t.cells.map((cell, i) => (
                  <td key={data.order[i]} className="px-2 text-center" title={t.matches.find((m) => m.run === data.order[i])?.reason || CELL_MARK[cell][2]}>
                    <span style={{ color: CELL_MARK[cell][1] }}>{CELL_MARK[cell][0]}</span>
                    {t.matches.some((m) => m.run === data.order[i] && m.method === "ai") && <span className="ml-0.5 text-[10px] text-emerald-400">AI</span>}
                  </td>
                ))}
                <td className="pl-3 text-xs font-medium" style={{ color: STATUS_TONE[t.status] }}>{STATUS_LABEL[t.status]}{t.fixed_in ? ` (${t.fixed_in})` : ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {data.tracks.length === 0 && <p className="text-sm text-[#666]">No findings in these runs.</p>}
      </div>
    </div>
  );
}

export function HistoryPanel({ runs }: { runs: RunsPayload | null }) {
  const [current, setCurrent] = useState("");
  const [baselines, setBaselines] = useState<string[]>([]);
  const [ai, setAi] = useState(false);
  const [data, setData] = useState<HistoryResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      setData(await api.history(current, baselines, ai));
    } catch (e) {
      setData(null);
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="space-y-4">
      <div className={`${card} space-y-4`}>
        <h2 className="text-sm font-semibold text-white">History across up to {MAX_BASELINES} earlier scans</h2>
        <RunSelect runs={runs} value={current} onChange={(v) => { setCurrent(v); setBaselines(baselines.filter((b) => b !== v)); }} label="Current scan" />
        <BaselinePicker runs={runs} current={current} value={baselines} onChange={setBaselines} ai={ai} onAi={setAi} />
        <button className={btnPrimary} onClick={() => void run()} disabled={busy || !current || baselines.length === 0}>
          {busy ? "Comparing..." : "Compare history"}
        </button>
      </div>
      {error && <Notice kind="error">Could not compare ({error}).</Notice>}
      {data && <HistoryGrid data={data} />}
    </div>
  );
}

export function CompareView({ runs }: { runs: RunsPayload | null }) {
  const [baseline, setBaseline] = useState("");
  const [current, setCurrent] = useState("");
  const result = useAsync(() => (baseline && current ? api.compare(baseline, current) : Promise.resolve(null)), [baseline, current]);
  return (
    <div className="space-y-6">
      <PageHeader title="Compare runs" subtitle="See what was fixed, what persists and what is new between two scans." />
      <div className={`${card} grid gap-4 sm:grid-cols-2`}>
        <RunSelect runs={runs} value={baseline} onChange={setBaseline} label="Baseline (older)" />
        <RunSelect runs={runs} value={current} onChange={setCurrent} label="Current (newer)" />
      </div>
      {result.loading && baseline && current ? <Loading /> : null}
      {result.error && <Notice kind="error">Could not compare these runs ({result.error}).</Notice>}
      {result.data && (
        <>
          <div className="grid grid-cols-3 gap-4 text-center">
            <div className={card}><p className="text-3xl font-semibold text-emerald-400">{result.data.fixed.length}</p><p className="text-xs text-[#888]">Fixed</p></div>
            <div className={card}><p className="text-3xl font-semibold text-amber-400">{result.data.persisting.length}</p><p className="text-xs text-[#888]">Persisting</p></div>
            <div className={card}><p className="text-3xl font-semibold text-red-400">{result.data.new.length}</p><p className="text-xs text-[#888]">New</p></div>
          </div>
          <p className="text-sm text-[#888]">
            Risk score {result.data.baseline.risk} to {result.data.current.risk}.
          </p>
          <Rows title="Fixed" rows={result.data.fixed} tone="#34d399" />
          <Rows title="Persisting" rows={result.data.persisting} tone="#fbbf24" />
          <Rows title="New" rows={result.data.new} tone="#f87171" />
        </>
      )}
      {!baseline || !current ? <Empty>Pick two runs to compare.</Empty> : null}
      <HistoryPanel runs={runs} />
    </div>
  );
}

export function AssetsView() {
  const { data, loading, reload } = useAsync(() => api.assets(), []);
  const settings = useAsync(() => api.settings(), []);
  const [edits, setEdits] = useState<Record<string, string>>({});
  const [saved, setSaved] = useState(false);
  if (loading || settings.loading) return <Loading />;
  const save = async () => {
    await api.saveSettings({ assetNames: { ...(settings.data?.assetNames ?? {}), ...edits } });
    setSaved(true);
    setEdits({});
    reload();
    settings.reload();
  };
  return (
    <div className="space-y-6">
      <PageHeader title="Assets" subtitle="Every target you have scanned. Friendly names are used in the UI, exports and PDF reports.">
        <button className={btnPrimary} onClick={() => void save()} disabled={Object.keys(edits).length === 0}>
          Save names
        </button>
      </PageHeader>
      {saved && <Notice kind="ok">Asset names saved.</Notice>}
      {!data?.length && <Empty>No assets yet. Run a scan to populate the inventory.</Empty>}
      <div className="space-y-3">
        {data?.map((a) => (
          <div key={a.target} className={`${card} grid items-center gap-4 lg:grid-cols-[1fr_16rem_auto]`}>
            <div className="min-w-0">
              <p className="truncate font-mono text-sm text-white">{a.target}</p>
              <p className="mt-1 text-xs text-[#666]">
                {a.runs} scan{a.runs === 1 ? "" : "s"} · last {a.last_scan ?? "n/a"} · {a.scan_mode ?? ""}
              </p>
              <p className="mt-1 text-xs text-[#888]">
                Open: {["critical", "high", "medium", "low"].map((s) => `${a.open_by_severity[s] ?? 0} ${s}`).join(" · ")}
              </p>
            </div>
            <input
              className={inputCls}
              placeholder="Friendly name"
              value={edits[a.target] ?? a.name}
              onChange={(e) => setEdits({ ...edits, [a.target]: e.target.value })}
              aria-label={`Friendly name for ${a.target}`}
            />
            <div className="text-right">
              <p className="text-2xl font-semibold text-white">{a.grade}</p>
              <p className="text-xs text-[#666]">risk {a.risk}</p>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

export function SearchView({ onOpen }: { onOpen: (run: string, id?: string) => void }) {
  const [q, setQ] = useState("");
  const { data, loading } = useAsync(() => (q.trim().length >= 2 ? api.search(q) : Promise.resolve([])), [q]);
  return (
    <div className="space-y-6">
      <PageHeader title="Search" subtitle="Search findings, endpoints, CWE and CVE identifiers and runs across every scan." />
      <input autoFocus className={inputCls} placeholder="Search, for example sql injection, /login, CWE-79" value={q} onChange={(e) => setQ(e.target.value)} />
      {loading && q.trim().length >= 2 ? <Loading /> : null}
      <div className="space-y-2">
        {data?.map((hit, i) => (
          <button key={i} onClick={() => onOpen(hit.run, hit.id)} className={`${card} flex w-full cursor-pointer items-center gap-3 py-3 text-left hover:border-[#444]`}>
            {hit.severity ? <SevPill severity={hit.severity} /> : <span className="rounded-full border border-[#333] px-2 py-0.5 text-xs text-[#888]">run</span>}
            <span className="min-w-0 flex-1 truncate text-sm text-white">{hit.title}</span>
            <span className="truncate text-xs text-[#666]">{hit.run}</span>
          </button>
        ))}
        {q.trim().length >= 2 && !loading && data?.length === 0 && <Empty>No matches.</Empty>}
      </div>
    </div>
  );
}

export function AuditView() {
  const { data, loading } = useAsync(() => api.audit(), []);
  if (loading) return <Loading />;
  return (
    <div className="space-y-6">
      <PageHeader title="Audit log" subtitle="Every triage change, export, report, share link and webhook delivery.">
        <button className={btnGhost} onClick={() => void api.downloadAudit()}>
          <Download className="h-4 w-4" /> Export CSV
        </button>
      </PageHeader>
      {!data?.length && <Empty>No activity recorded yet.</Empty>}
      <div className={`${card} divide-y divide-[#1a1a1a] p-0`}>
        {data?.map((e, i) => {
          const { ts, action, ...rest } = e;
          return (
            <div key={i} className="flex flex-wrap items-baseline gap-x-4 gap-y-1 px-5 py-3 text-sm">
              <span className="w-44 flex-shrink-0 font-mono text-xs text-[#666]">{ts}</span>
              <span className="w-40 flex-shrink-0 font-medium text-white">{action}</span>
              <span className="min-w-0 flex-1 truncate text-xs text-[#888]">
                {Object.entries(rest).map(([k, v]) => `${k}=${String(v)}`).join("  ")}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
