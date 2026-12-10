import { useEffect, useState } from "react";
import { Copy, Download, FileText, Link2, Plus, Trash2 } from "lucide-react";
import {
  api,
  REPORT_SECTIONS,
  REPORT_TYPES,
  type Branding,
  type PreparedBy,
  type ReportOptions,
} from "@/data/workspaceApi";
import type { RunsPayload } from "@/data/serverSource";
import { btnGhost, btnPrimary, card, Field, inputCls, Loading, Notice, PageHeader, useAsync } from "./ui";
import { BaselinePicker, RunSelect } from "./RunViews";

const EXPORTS = [
  ["csv", "CSV"],
  ["json", "JSON"],
  ["sarif", "SARIF"],
  ["markdown", "Markdown"],
  ["html", "HTML"],
  ["jira", "Jira / Linear CSV"],
] as const;

function readLogo(file: File, done: (dataUrl: string) => void) {
  const reader = new FileReader();
  reader.onload = () => done(String(reader.result));
  reader.readAsDataURL(file);
}

export default function ReportBuilder({ activeRun, runs }: { activeRun: string | null; runs: RunsPayload | null }) {
  const settings = useAsync(() => api.settings(), []);
  const assets = useAsync(() => api.assets(), []);
  const [run, setRun] = useState(activeRun ?? "");
  const [opts, setOpts] = useState<ReportOptions | null>(null);
  const [baseline, setBaseline] = useState("");
  const [baselines, setBaselines] = useState<string[]>([]);
  const [aiMatch, setAiMatch] = useState(false);
  const [compareHistory, setCompareHistory] = useState(false);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ kind: "ok" | "error"; text: string } | null>(null);
  const [shareDays, setShareDays] = useState(7);
  const [sharePoc, setSharePoc] = useState(false);
  const [shareLink, setShareLink] = useState("");
  const [exportPoc, setExportPoc] = useState(true);

  useEffect(() => {
    if (!settings.data || opts) return;
    const b = settings.data.branding;
    setOpts({
      reportType: "technical",
      title: "",
      subtitle: "",
      clientName: b.clientName,
      providerName: b.providerName,
      preparedBy: b.preparedBy,
      assetNames: settings.data.assetNames,
      logo: b.logo,
      accentColor: b.accentColor || "#16a34a",
      classification: b.classification,
      footerNote: b.footerNote,
      reportDate: "",
      version: "1.0",
      sections: Object.fromEntries(REPORT_SECTIONS.map(([id]) => [id, true])),
      minSeverity: "info",
      includeResolved: false,
    });
  }, [settings.data, opts]);

  if (settings.loading || !opts) return <Loading />;
  const set = <K extends keyof ReportOptions>(key: K, value: ReportOptions[K]) => setOpts({ ...opts, [key]: value });
  const runParam = run || null;
  const finishWith = (kind: "ok" | "error", text: string) => setMessage({ kind, text });

  const setPerson = (i: number, patch: Partial<PreparedBy>) =>
    set("preparedBy", opts.preparedBy.map((p, j) => (i === j ? { ...p, ...patch } : p)));

  const saveDefaults = async () => {
    const branding: Branding = {
      providerName: opts.providerName,
      clientName: opts.clientName,
      preparedBy: opts.preparedBy,
      logo: opts.logo,
      accentColor: opts.accentColor,
      classification: opts.classification,
      footerNote: opts.footerNote,
    };
    try {
      await api.saveSettings({ branding, assetNames: opts.assetNames });
      finishWith("ok", "Branding and asset names saved as your defaults.");
    } catch (e) {
      finishWith("error", `Could not save defaults (${(e as Error).message}).`);
    }
  };

  const condensedCompare = opts?.reportType === "condensed" && compareHistory;

  const generate = async () => {
    setBusy(true);
    setMessage(null);
    try {
      const name = await api.pdf(runParam, { ...opts, compareHistory: condensedCompare }, opts.reportType === "retest" ? baseline || null : null, password, condensedCompare ? baselines : [], condensedCompare && aiMatch);
      finishWith("ok", `Downloaded ${name}.`);
    } catch (e) {
      finishWith("error", `Could not generate the PDF (${(e as Error).message}).`);
    } finally {
      setBusy(false);
    }
  };

  const share = async () => {
    try {
      const s = await api.createShare(runParam, shareDays, sharePoc);
      setShareLink(`${window.location.origin}/share/${s.token}`);
    } catch (e) {
      finishWith("error", `Could not create the link (${(e as Error).message}).`);
    }
  };

  const assetRows = assets.data ?? [];
  return (
    <div className="space-y-6">
      <PageHeader title="Reports" subtitle="Generate a branded PDF, export findings, or share a read-only link. Nothing leaves this machine." />
      {message && <Notice kind={message.kind}>{message.text}</Notice>}

      <div className={`${card} grid gap-4 sm:grid-cols-2`}>
        <RunSelect runs={runs} value={run} onChange={setRun} label={activeRun ? "Run (default: current)" : "Run"} />
        <div className="flex items-end text-xs text-[#666]">Leave empty to use the run this viewer was opened on.</div>
      </div>

      <div className={`${card} space-y-4`}>
        <h2 className="text-sm font-semibold text-white">Report type</h2>
        <div className="grid gap-3 sm:grid-cols-2">
          {REPORT_TYPES.map((t) => (
            <button
              key={t.id}
              onClick={() => set("reportType", t.id)}
              className={`cursor-pointer rounded-lg border p-3 text-left transition-colors ${
                opts.reportType === t.id ? "border-emerald-500/60 bg-emerald-500/[0.07]" : "border-[#2a2a2a] hover:border-[#444]"
              }`}
            >
              <p className="text-sm font-semibold text-white">{t.label}</p>
              <p className="mt-0.5 text-xs text-[#888]">{t.desc}</p>
            </button>
          ))}
        </div>
        {opts.reportType === "condensed" && (
          <div className="space-y-3">
            <label className="flex cursor-pointer items-center gap-2 text-sm text-[#ccc]">
              <input type="checkbox" checked={compareHistory} onChange={(e) => setCompareHistory(e.target.checked)} />
              Compare with earlier scans
            </label>
            {compareHistory ? (
              <>
                <BaselinePicker runs={runs} current={run || activeRun || ""} value={baselines} onChange={setBaselines} ai={aiMatch} onAi={setAiMatch} />
                <p className="text-xs text-[#666]">
                  Leave all unchecked to use the latest earlier scans of the same target. A finding is only listed as fixed once a scan or retest re-tested it.
                </p>
              </>
            ) : (
              <p className="text-xs text-[#666]">Exports this scan only: its findings, those marked fixed in triage, and what remains open.</p>
            )}
          </div>
        )}
        {opts.reportType === "retest" && <RunSelect runs={runs} value={baseline} onChange={setBaseline} label="Baseline run to compare against" />}
      </div>

      <div className={`${card} space-y-4`}>
        <h2 className="text-sm font-semibold text-white">Names and branding</h2>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Scan / report name" hint="Shown on the cover and in the file name.">
            <input className={inputCls} value={opts.title} onChange={(e) => set("title", e.target.value)} placeholder="Q4 External Penetration Test" />
          </Field>
          <Field label="Subtitle">
            <input className={inputCls} value={opts.subtitle} onChange={(e) => set("subtitle", e.target.value)} placeholder="Customer portal and public API" />
          </Field>
          <Field label="Client name">
            <input className={inputCls} value={opts.clientName} onChange={(e) => set("clientName", e.target.value)} />
          </Field>
          <Field label="Provider / company name">
            <input className={inputCls} value={opts.providerName} onChange={(e) => set("providerName", e.target.value)} />
          </Field>
          <Field label="Classification">
            <input className={inputCls} value={opts.classification} onChange={(e) => set("classification", e.target.value)} placeholder="CONFIDENTIAL" />
          </Field>
          <Field label="Report date" hint="Defaults to today.">
            <input className={inputCls} type="date" value={opts.reportDate} onChange={(e) => set("reportDate", e.target.value)} />
          </Field>
          <Field label="Version">
            <input className={inputCls} value={opts.version} onChange={(e) => set("version", e.target.value)} />
          </Field>
          <Field label="Footer note">
            <input className={inputCls} value={opts.footerNote} onChange={(e) => set("footerNote", e.target.value)} />
          </Field>
          <Field label="Accent color">
            <div className="flex items-center gap-2">
              <input type="color" aria-label="Accent color" className="h-9 w-12 cursor-pointer rounded border border-[#333] bg-black" value={opts.accentColor} onChange={(e) => set("accentColor", e.target.value)} />
              <input className={inputCls} value={opts.accentColor} onChange={(e) => set("accentColor", e.target.value)} />
            </div>
          </Field>
          <Field label="Logo" hint="PNG or JPEG, shown on the cover.">
            <div className="flex items-center gap-2">
              <input type="file" accept="image/png,image/jpeg" className="text-xs text-[#aaa]" onChange={(e) => e.target.files?.[0] && readLogo(e.target.files[0], (url) => set("logo", url))} />
              {opts.logo && (
                <>
                  <img src={opts.logo} alt="Logo preview" className="h-8 max-w-[5rem] rounded bg-white/90 object-contain p-0.5" />
                  <button className={btnGhost} onClick={() => set("logo", "")}>Remove</button>
                </>
              )}
            </div>
          </Field>
        </div>

        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wide text-[#888]">Prepared by</span>
            <button className={btnGhost} onClick={() => set("preparedBy", [...opts.preparedBy, { name: "", email: "", role: "" }])}>
              <Plus className="h-4 w-4" /> Add person
            </button>
          </div>
          {opts.preparedBy.map((p, i) => (
            <div key={i} className="grid gap-2 sm:grid-cols-[1fr_1fr_1fr_auto]">
              <input className={inputCls} placeholder="Name" value={p.name} onChange={(e) => setPerson(i, { name: e.target.value })} />
              <input className={inputCls} placeholder="Role" value={p.role} onChange={(e) => setPerson(i, { role: e.target.value })} />
              <input className={inputCls} placeholder="Email" value={p.email} onChange={(e) => setPerson(i, { email: e.target.value })} />
              <button className={btnGhost} aria-label="Remove person" onClick={() => set("preparedBy", opts.preparedBy.filter((_, j) => j !== i))}>
                <Trash2 className="h-4 w-4" />
              </button>
            </div>
          ))}
        </div>

        <div className="space-y-2">
          <span className="text-xs font-medium uppercase tracking-wide text-[#888]">Asset names</span>
          {assetRows.length === 0 && <p className="text-sm text-[#666]">Targets from your scans appear here so you can give them friendly names.</p>}
          {assetRows.map((a) => (
            <div key={a.target} className="grid items-center gap-2 sm:grid-cols-2">
              <span className="truncate font-mono text-xs text-[#aaa]" title={a.target}>{a.target}</span>
              <input
                className={inputCls}
                placeholder="Friendly name"
                value={opts.assetNames[a.target] ?? ""}
                onChange={(e) => set("assetNames", { ...opts.assetNames, [a.target]: e.target.value })}
              />
            </div>
          ))}
        </div>
      </div>

      <div className={`${card} space-y-4`}>
        <h2 className="text-sm font-semibold text-white">Contents</h2>
        <div className="grid gap-2 sm:grid-cols-2">
          {REPORT_SECTIONS.map(([id, label]) => (
            <label key={id} className="flex cursor-pointer items-center gap-2 text-sm text-[#ccc]">
              <input type="checkbox" checked={opts.sections[id] !== false} onChange={(e) => set("sections", { ...opts.sections, [id]: e.target.checked })} />
              {label}
            </label>
          ))}
        </div>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Minimum severity">
            <select className={inputCls} value={opts.minSeverity} onChange={(e) => set("minSeverity", e.target.value)}>
              {["info", "low", "medium", "high", "critical"].map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </Field>
          <Field label="Encrypt with password" hint="Optional. Leave empty for an unencrypted PDF.">
            <input className={inputCls} type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />
          </Field>
        </div>
        <label className="flex cursor-pointer items-center gap-2 text-sm text-[#ccc]">
          <input type="checkbox" checked={opts.includeResolved} onChange={(e) => set("includeResolved", e.target.checked)} />
          Include findings marked fixed, ignored or accepted risk
        </label>
      </div>

      <div className="flex flex-wrap gap-3">
        <button className={btnPrimary} onClick={() => void generate()} disabled={busy || (opts.reportType === "retest" && !baseline)}>
          <FileText className="h-4 w-4" /> {busy ? "Generating..." : "Generate PDF"}
        </button>
        <button className={btnGhost} onClick={() => void saveDefaults()}>Save branding as default</button>
      </div>

      <div className={`${card} space-y-3`}>
        <h2 className="text-sm font-semibold text-white">Export findings</h2>
        <div className="flex flex-wrap items-center gap-2">
          {EXPORTS.map(([fmt, label]) => (
            <button key={fmt} className={btnGhost} onClick={() => void api.exportRun(runParam, fmt, exportPoc).catch((e: Error) => finishWith("error", `Export failed (${e.message}).`))}>
              <Download className="h-4 w-4" /> {label}
            </button>
          ))}
        </div>
        <label className="flex cursor-pointer items-center gap-2 text-xs text-[#888]">
          <input type="checkbox" checked={exportPoc} onChange={(e) => setExportPoc(e.target.checked)} /> Include proof-of-concept code and evidence
        </label>
      </div>

      <div className={`${card} space-y-3`}>
        <h2 className="text-sm font-semibold text-white">Read-only share link</h2>
        <p className="text-xs text-[#888]">Anyone who can reach this viewer's address and has the link can read the report until it expires. Use it on a trusted network, with the viewer started with --host.</p>
        <div className="flex flex-wrap items-center gap-3">
          <select aria-label="Expires after" className={`${inputCls} w-auto`} value={shareDays} onChange={(e) => setShareDays(Number(e.target.value))}>
            {[1, 7, 30, 90].map((d) => <option key={d} value={d}>Expires in {d} day{d === 1 ? "" : "s"}</option>)}
          </select>
          <label className="flex cursor-pointer items-center gap-2 text-sm text-[#ccc]">
            <input type="checkbox" checked={sharePoc} onChange={(e) => setSharePoc(e.target.checked)} /> Include PoC
          </label>
          <button className={btnGhost} onClick={() => void share()}><Link2 className="h-4 w-4" /> Create link</button>
        </div>
        {shareLink && (
          <div className="flex items-center gap-2">
            <input readOnly className={inputCls} value={shareLink} onFocus={(e) => e.currentTarget.select()} />
            <button className={btnGhost} onClick={() => void navigator.clipboard?.writeText(shareLink)}><Copy className="h-4 w-4" /> Copy</button>
          </div>
        )}
      </div>
    </div>
  );
}
