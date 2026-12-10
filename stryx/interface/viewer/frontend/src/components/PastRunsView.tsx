import { ChevronRight } from "lucide-react";
import { useState } from "react";
import type { RunListEntry, RunsPayload, RunSeverityCounts } from "@/data/serverSource";
import { api, type RunAction } from "@/data/workspaceApi";
import { runTitle } from "@/lib/target-utils";
import { btnGhost, Empty, inputCls, Loading, Notice, useAsync } from "@/views/ui";

/** "Past runs" panel: every run on this machine; selecting one threads ?run=<name> through the data fetches. */

const SEV = [
  { key: "critical", dot: "bg-red-500", text: "text-red-500" },
  { key: "high", dot: "bg-orange-500", text: "text-orange-500" },
  { key: "medium", dot: "bg-yellow-500", text: "text-yellow-500" },
  { key: "low", dot: "bg-blue-500", text: "text-blue-500" },
] as const;

function SeverityChips({ counts }: { counts: RunSeverityCounts }) {
  const shown = SEV.filter((s) => counts[s.key] > 0);
  if (shown.length === 0) {
    return <span className="text-xs text-[#555]">No findings</span>;
  }
  return (
    <div className="flex items-center gap-3">
      {shown.map((s) => (
        <div key={s.key} className="flex items-center gap-1.5">
          <span className={`h-2 w-2 rounded-full ${s.dot}`} aria-hidden="true" />
          <span className={`text-xs tabular-nums ${s.text}`}>{counts[s.key]}</span>
        </div>
      ))}
    </div>
  );
}

function formatDate(iso: string | null): string | null {
  if (!iso) return null;
  const normalized = iso.trim().replace(" UTC", "Z").replace(" ", "T");
  const d = new Date(normalized);
  if (Number.isNaN(d.getTime())) return null;
  return d.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
  });
}

/**
 * Relative time ("just now" / "5m ago" / "3h ago" / "2d ago"), falling back to
 * the absolute date for anything older than a week ().
 */
function formatTimeAgo(iso: string | null): string | null {
  if (!iso) return null;
  const normalized = iso.trim().replace(" UTC", "Z").replace(" ", "T");
  const d = new Date(normalized);
  if (Number.isNaN(d.getTime())) return null;
  const diffMs = Date.now() - d.getTime();
  const mins = Math.floor(diffMs / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  if (days < 7) return `${days}d ago`;
  return formatDate(iso);
}

interface PastRunsViewProps {
  runs: RunsPayload | null;
  activeRun: string | null;
  onSelectRun: (name: string) => void;
  onChanged: (name: string, action: RunAction) => void;
}

export default function PastRunsView({
  runs,
  activeRun,
  onSelectRun,
  onChanged,
}: PastRunsViewProps) {
  const [inTrash, setInTrash] = useState(false);
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ kind: "ok" | "error"; text: string } | null>(null);
  const trash = useAsync(() => inTrash ? api.trashedRuns() : Promise.resolve(null), [inTrash]);
  const list = inTrash ? trash.data : runs;
  const rows = list?.runs ?? [];
  const statuses = Array.from(new Set(rows.map((row) => row.status || "unknown"))).sort();
  const search = query.trim().toLowerCase();
  const visible = rows.filter((row) =>
    (!status || (row.status || "unknown") === status) &&
    [row.name, row.display_name, row.target].some((value) => value?.toLowerCase().includes(search)),
  );

  const manage = async (run: RunListEntry, action: RunAction) => {
    if (action === "delete" && !window.confirm(`Permanently delete ${run.name} and all of its scan files?`)) return;
    setBusy(true);
    setMessage(null);
    try {
      await api.manageRun(run.name, action);
      onChanged(run.name, action);
      if (inTrash) trash.reload();
      const result = { trash: "moved to Trash", restore: "restored", delete: "permanently deleted" }[action];
      setMessage({ kind: "ok", text: `${run.name} ${result}.` });
    } catch (error) {
      setMessage({ kind: "error", text: error instanceof Error ? error.message : "Could not update the scan." });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <button className={btnGhost} aria-pressed={!inTrash} disabled={busy} onClick={() => { setInTrash(false); setStatus(""); }}>History</button>
        <button className={btnGhost} aria-pressed={inTrash} disabled={busy} onClick={() => { setInTrash(true); setStatus(""); }}>Trash</button>
        <input className={`${inputCls} max-w-xs`} aria-label="Search scans" placeholder="Search by scan name or target" value={query} onChange={(event) => setQuery(event.target.value)} />
        <select className={`${inputCls} max-w-40`} aria-label="Scan status" value={status} onChange={(event) => setStatus(event.target.value)}>
          <option value="">All statuses</option>
          {statuses.map((value) => <option key={value} value={value}>{value}</option>)}
        </select>
      </div>
      {message && <div role="status"><Notice kind={message.kind}>{message.text}</Notice></div>}
      {inTrash && trash.error && <Notice kind="error">{trash.error}</Notice>}
      {!list && !(inTrash && trash.error) && <Loading />}
      {list && !visible.length && <Empty>{list.locked ? "Open the authorized viewer link to see scans." : rows.length ? "No scans match these filters." : inTrash ? "Trash is empty." : "No past runs found."}</Empty>}
      {visible.map((run) => {
        const active = run.name === activeRun;
        const date = formatTimeAgo(run.start_time) ?? formatTimeAgo(run.end_time);
        const title = runTitle(run.target, run.display_name || run.name);
        const Label = inTrash ? "div" : "button";
        return (
          <div
            key={run.name}
            className={`animate-card-in group flex w-full flex-wrap items-center gap-2 rounded-lg border px-4 py-3 transition-colors ${
              active
                ? "border-[#444] bg-[rgba(255,255,255,0.04)]"
                : "border-[#222] bg-[rgba(255,255,255,0.02)] hover:border-[#444]"
            }`}
          >
            <Label onClick={inTrash ? undefined : () => onSelectRun(run.name)} className={`flex min-w-0 flex-1 items-center gap-4 text-left ${inTrash ? "" : "cursor-pointer"}`}>
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-2">
                <span className="truncate text-sm font-medium text-white">{title}</span>
                {active && !inTrash && (
                  <span className="rounded-full px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-emerald-400" style={{ border: "1px solid rgba(16,185,129,0.3)" }}>
                    Active
                  </span>
                )}
              </div>
              <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-[#666]">
                {run.scan_mode && <span className="capitalize">{run.scan_mode}</span>}
                {run.scan_mode && (date || run.status) && <span className="text-[#333]">·</span>}
                {date && <span>{date}</span>}
                {date && run.status && <span className="text-[#333]">·</span>}
                {run.status && <span className="capitalize">{run.status}</span>}
                <span className="break-all">{run.name}</span>
              </div>
            </div>
            <SeverityChips counts={run.severity_counts} />
            {!inTrash && <ChevronRight className="h-4 w-4 flex-shrink-0 text-[#555]" aria-hidden="true" />}
            </Label>
            {inTrash ? (
              <div className="flex gap-2">
                <button className={btnGhost} disabled={busy} onClick={() => void manage(run, "restore")}>Restore</button>
                <button className={`${btnGhost} text-red-300`} disabled={busy} onClick={() => void manage(run, "delete")}>Delete permanently</button>
              </div>
            ) : run.finished && (
              <button className={btnGhost} disabled={busy} onClick={() => void manage(run, "trash")}>Move to Trash</button>
            )}
          </div>
        );
      })}
    </div>
  );
}
