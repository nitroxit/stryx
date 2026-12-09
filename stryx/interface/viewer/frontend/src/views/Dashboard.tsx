import { api, SEVERITIES } from "@/data/workspaceApi";
import { Empty, Loading, PageHeader, SEV_HEX, Stat, card, useAsync } from "./ui";

const GRADE_COLOR: Record<string, string> = { A: "#16a34a", B: "#65a30d", C: "#ca8a04", D: "#ea580c", F: "#dc2626" };

function Bar({ label, value, max, color }: { label: string; value: number; max: number; color: string }) {
  return (
    <div className="flex items-center gap-3 text-sm">
      <span className="w-40 flex-shrink-0 truncate text-[#aaa]" title={label}>
        {label}
      </span>
      <div className="h-2 flex-1 rounded-full bg-[#1a1a1a]">
        <div className="h-2 rounded-full" style={{ width: `${max ? (value / max) * 100 : 0}%`, background: color }} />
      </div>
      <span className="w-8 text-right tabular-nums text-[#888]">{value}</span>
    </div>
  );
}

function Trend({ points }: { points: { risk: number; name: string }[] }) {
  if (points.length < 2) return <p className="text-sm text-[#666]">Run at least two scans to see a trend.</p>;
  const w = 600;
  const h = 120;
  const step = w / (points.length - 1);
  const path = points.map((p, i) => `${i === 0 ? "M" : "L"}${(i * step).toFixed(1)},${(h - (p.risk / 100) * h).toFixed(1)}`).join(" ");
  return (
    <svg viewBox={`0 0 ${w} ${h}`} className="h-32 w-full" preserveAspectRatio="none" role="img" aria-label="Risk score over time">
      <path d={path} fill="none" stroke="#22c55e" strokeWidth="2" vectorEffect="non-scaling-stroke" />
      {points.map((p, i) => (
        <circle key={i} cx={i * step} cy={h - (p.risk / 100) * h} r="3" fill="#22c55e">
          <title>{`${p.name}: risk ${p.risk}`}</title>
        </circle>
      ))}
    </svg>
  );
}

export default function Dashboard() {
  const { data, error, loading } = useAsync(() => api.analytics(), []);
  if (loading) return <Loading />;
  if (error || !data) return <Empty>Could not load analytics ({error}).</Empty>;
  const sevMax = Math.max(1, ...SEVERITIES.map((s) => data.open_by_severity[s] ?? 0));
  const grade = data.risk_grade.charAt(0);
  const timeline = [...data.timeline].reverse();
  const days = Object.entries(data.heatmap).sort(([a], [b]) => a.localeCompare(b)).slice(-42);
  return (
    <div className="space-y-6">
      <PageHeader title="Security dashboard" subtitle={`Across ${data.runs} scan${data.runs === 1 ? "" : "s"} in this workspace.`} />
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-5">
        <Stat label="Risk score" value={data.risk_score} sub={`Grade ${data.risk_grade}`} color={GRADE_COLOR[grade] ?? "#fff"} />
        <Stat label="Open findings" value={data.open} sub={`${data.findings} total`} />
        <Stat label="Resolved" value={data.resolved} />
        <Stat label="Overdue (SLA)" value={data.overdue} color={data.overdue ? "#dc2626" : undefined} />
        <Stat label="Mean time to fix" value={data.mttr_days == null ? "n/a" : `${data.mttr_days}d`} />
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <div className={`${card} space-y-3`}>
          <h2 className="text-sm font-semibold text-white">Open findings by severity</h2>
          {SEVERITIES.map((s) => (
            <Bar key={s} label={s[0].toUpperCase() + s.slice(1)} value={data.open_by_severity[s] ?? 0} max={sevMax} color={SEV_HEX[s]} />
          ))}
        </div>
        <div className={`${card} space-y-3`}>
          <h2 className="text-sm font-semibold text-white">OWASP Top 10 exposure</h2>
          {data.owasp.length === 0 && <p className="text-sm text-[#666]">No mapped findings yet.</p>}
          {data.owasp.slice(0, 8).map((o) => (
            <Bar key={o.code} label={`${o.code} ${o.name}`} value={o.count} max={data.owasp[0].count} color="#38bdf8" />
          ))}
        </div>
        <div className={`${card} space-y-3`}>
          <h2 className="text-sm font-semibold text-white">Risk trend</h2>
          <Trend points={timeline} />
        </div>
        <div className={`${card} space-y-3`}>
          <h2 className="text-sm font-semibold text-white">Most exposed assets</h2>
          {data.top_assets.length === 0 && <p className="text-sm text-[#666]">No assets yet.</p>}
          {data.top_assets.map(([name, n]) => (
            <Bar key={name} label={name} value={n} max={data.top_assets[0][1]} color="#f59e0b" />
          ))}
        </div>
        <div className={`${card} space-y-3`}>
          <h2 className="text-sm font-semibold text-white">Common weaknesses (CWE)</h2>
          {data.top_cwes.length === 0 && <p className="text-sm text-[#666]">No CWE data yet.</p>}
          {data.top_cwes.map(([cwe, n]) => (
            <Bar key={cwe} label={cwe} value={n} max={data.top_cwes[0][1]} color="#a78bfa" />
          ))}
        </div>
        <div className={`${card} space-y-3`}>
          <h2 className="text-sm font-semibold text-white">Scan activity</h2>
          <div className="flex flex-wrap gap-1">
            {days.length === 0 && <p className="text-sm text-[#666]">No scans yet.</p>}
            {days.map(([day, n]) => (
              <span key={day} title={`${day}: ${n} scan${n === 1 ? "" : "s"}`} className="h-4 w-4 rounded-sm" style={{ background: `rgba(34,197,94,${Math.min(0.2 + n * 0.25, 1)})` }} />
            ))}
          </div>
        </div>
      </div>
      <div className={`${card} space-y-2`}>
        <h2 className="text-sm font-semibold text-white">Recent scans</h2>
        {timeline.slice(-8).reverse().map((t) => (
          <div key={t.run} className="flex items-center gap-3 border-t border-[#1a1a1a] pt-2 text-sm first:border-0 first:pt-0">
            <span className="min-w-0 flex-1 truncate text-white">{t.name}</span>
            <span className="hidden truncate font-mono text-xs text-[#666] sm:block">{t.target}</span>
            <span className="text-xs text-[#888]">{t.date}</span>
            {SEVERITIES.slice(0, 4).map((s) =>
              t.counts[s] ? (
                <span key={s} title={s} className="rounded px-1.5 py-0.5 text-xs font-semibold tabular-nums" style={{ color: SEV_HEX[s], background: `${SEV_HEX[s]}1f` }}>
                  {t.counts[s]}
                </span>
              ) : null
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
