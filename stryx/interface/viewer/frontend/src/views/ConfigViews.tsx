import { useEffect, useState } from "react";
import { Plus, Send, Trash2 } from "lucide-react";
import { api, type Schedule, type Webhook, type WorkspaceSettings } from "@/data/workspaceApi";
import { btnGhost, btnPrimary, card, Field, inputCls, Loading, Notice, PageHeader, useAsync } from "./ui";

const EVENTS = [
  ["finding.triaged", "Finding triaged"],
  ["finding.pushed", "Finding pushed manually"],
  ["report.generated", "Report generated"],
  ["scan.completed", "Scheduled scan completed"],
] as const;

function useSettingsDraft() {
  const { data, loading, reload } = useAsync(() => api.settings(), []);
  const [draft, setDraft] = useState<WorkspaceSettings | null>(null);
  useEffect(() => {
    if (data) setDraft(data);
  }, [data]);
  return { draft, setDraft, loading, reload };
}

const newId = () => Math.random().toString(16).slice(2, 10);

export function IntegrationsView() {
  const { draft, setDraft, loading, reload } = useSettingsDraft();
  const [message, setMessage] = useState<{ kind: "ok" | "error"; text: string } | null>(null);
  if (loading || !draft) return <Loading />;
  const hooks = draft.webhooks;
  const update = (i: number, patch: Partial<Webhook>) =>
    setDraft({ ...draft, webhooks: hooks.map((h, j) => (i === j ? { ...h, ...patch } : h)) });
  const save = async () => {
    try {
      const saved = await api.saveSettings({ webhooks: hooks });
      setDraft(saved);
      setMessage({ kind: "ok", text: "Integrations saved. Entries with an invalid URL were dropped." });
      reload();
    } catch (e) {
      setMessage({ kind: "error", text: `Could not save (${(e as Error).message}).` });
    }
  };
  const test = async (hook: Webhook) => {
    try {
      const r = await api.testWebhook(hook);
      setMessage({ kind: r.ok ? "ok" : "error", text: `${hook.name}: ${r.ok ? "delivered" : "failed"} (${r.detail}).` });
    } catch (e) {
      setMessage({ kind: "error", text: `${hook.name}: could not send test (${(e as Error).message}).` });
    }
  };
  return (
    <div className="space-y-6">
      <PageHeader title="Integrations" subtitle="Send findings and events to Slack, Discord, Microsoft Teams or any HTTP endpoint.">
        <button
          className={btnGhost}
          onClick={() =>
            setDraft({
              ...draft,
              webhooks: [
                ...hooks,
                { id: newId(), name: "New webhook", kind: "slack", url: "", events: EVENTS.map(([e]) => e), enabled: true, min_severity: "low" },
              ],
            })
          }
        >
          <Plus className="h-4 w-4" /> Add webhook
        </button>
        <button className={btnPrimary} onClick={() => void save()}>Save</button>
      </PageHeader>
      {message && <Notice kind={message.kind}>{message.text}</Notice>}
      {hooks.length === 0 && <div className={`${card} text-sm text-[#888]`}>No webhooks yet. Jira and Linear users can use the Jira / Linear CSV export on the Reports page.</div>}
      {hooks.map((h, i) => (
        <div key={h.id} className={`${card} space-y-4`}>
          <div className="grid gap-4 sm:grid-cols-3">
            <Field label="Name"><input className={inputCls} value={h.name} onChange={(e) => update(i, { name: e.target.value })} /></Field>
            <Field label="Type">
              <select className={inputCls} value={h.kind} onChange={(e) => update(i, { kind: e.target.value as Webhook["kind"] })}>
                <option value="slack">Slack</option>
                <option value="discord">Discord</option>
                <option value="teams">Microsoft Teams</option>
                <option value="generic">Generic JSON</option>
              </select>
            </Field>
            <Field label="Minimum severity">
              <select className={inputCls} value={h.min_severity} onChange={(e) => update(i, { min_severity: e.target.value as Webhook["min_severity"] })}>
                {["low", "medium", "high", "critical"].map((s) => <option key={s}>{s}</option>)}
              </select>
            </Field>
          </div>
          <Field label="Webhook URL"><input className={inputCls} value={h.url} onChange={(e) => update(i, { url: e.target.value })} placeholder="https://hooks.slack.com/services/..." /></Field>
          <div className="flex flex-wrap gap-4">
            {EVENTS.map(([ev, label]) => (
              <label key={ev} className="flex cursor-pointer items-center gap-2 text-sm text-[#ccc]">
                <input type="checkbox" checked={h.events.includes(ev)} onChange={(e) => update(i, { events: e.target.checked ? [...h.events, ev] : h.events.filter((x) => x !== ev) })} />
                {label}
              </label>
            ))}
          </div>
          <div className="flex items-center gap-3">
            <label className="flex cursor-pointer items-center gap-2 text-sm text-[#ccc]">
              <input type="checkbox" checked={h.enabled} onChange={(e) => update(i, { enabled: e.target.checked })} /> Enabled
            </label>
            <button className={btnGhost} onClick={() => void test(h)}><Send className="h-4 w-4" /> Send test</button>
            <button className={`${btnGhost} ml-auto`} onClick={() => setDraft({ ...draft, webhooks: hooks.filter((_, j) => j !== i) })}><Trash2 className="h-4 w-4" /> Remove</button>
          </div>
        </div>
      ))}
    </div>
  );
}

export function SchedulesView() {
  const { draft, setDraft, loading, reload } = useSettingsDraft();
  const [message, setMessage] = useState<{ kind: "ok" | "error"; text: string } | null>(null);
  if (loading || !draft) return <Loading />;
  const items = draft.schedules;
  const update = (i: number, patch: Partial<Schedule>) =>
    setDraft({ ...draft, schedules: items.map((s, j) => (i === j ? { ...s, ...patch } : s)) });
  const save = async () => {
    try {
      setDraft(await api.saveSettings({ schedules: items }));
      setMessage({ kind: "ok", text: "Schedules saved. Run `stryx schedule run` to start executing them." });
      reload();
    } catch (e) {
      setMessage({ kind: "error", text: `Could not save (${(e as Error).message}).` });
    }
  };
  return (
    <div className="space-y-6">
      <PageHeader title="Scheduled scans" subtitle="Recurring scans for the targets you care about. A scheduler process on your machine launches them.">
        <button
          className={btnGhost}
          onClick={() =>
            setDraft({ ...draft, schedules: [...items, { id: newId(), name: "", target: "", scan_mode: "standard", interval: "weekly", instruction: "", enabled: true, last_run: null }] })
          }
        >
          <Plus className="h-4 w-4" /> Add schedule
        </button>
        <button className={btnPrimary} onClick={() => void save()}>Save</button>
      </PageHeader>
      <div className={`${card} text-sm text-[#aaa]`}>
        Schedules run only while <code className="rounded bg-[#1a1a1a] px-1.5 py-0.5 text-emerald-300">stryx schedule run</code> is running in a terminal or a service. Each run uses your configured LLM and Docker.
      </div>
      {message && <Notice kind={message.kind}>{message.text}</Notice>}
      {items.map((s, i) => (
        <div key={s.id} className={`${card} space-y-4`}>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Target"><input className={inputCls} value={s.target} onChange={(e) => update(i, { target: e.target.value })} placeholder="https://app.example.com" /></Field>
            <Field label="Name"><input className={inputCls} value={s.name} onChange={(e) => update(i, { name: e.target.value })} /></Field>
            <Field label="Repeat">
              <select className={inputCls} value={s.interval} onChange={(e) => update(i, { interval: e.target.value as Schedule["interval"] })}>
                {["hourly", "daily", "weekly", "monthly"].map((v) => <option key={v}>{v}</option>)}
              </select>
            </Field>
            <Field label="Scan mode">
              <select className={inputCls} value={s.scan_mode} onChange={(e) => update(i, { scan_mode: e.target.value as Schedule["scan_mode"] })}>
                {["quick", "standard", "deep"].map((v) => <option key={v}>{v}</option>)}
              </select>
            </Field>
          </div>
          <Field label="Instructions (optional)"><input className={inputCls} value={s.instruction} onChange={(e) => update(i, { instruction: e.target.value })} /></Field>
          <div className="flex items-center gap-3 text-sm text-[#ccc]">
            <label className="flex cursor-pointer items-center gap-2"><input type="checkbox" checked={s.enabled} onChange={(e) => update(i, { enabled: e.target.checked })} /> Enabled</label>
            <span className="text-xs text-[#666]">Last run: {s.last_run ?? "never"}</span>
            <button className={`${btnGhost} ml-auto`} onClick={() => setDraft({ ...draft, schedules: items.filter((_, j) => j !== i) })}><Trash2 className="h-4 w-4" /> Remove</button>
          </div>
        </div>
      ))}
    </div>
  );
}

export function SettingsView() {
  const { draft, setDraft, loading } = useSettingsDraft();
  const [message, setMessage] = useState<{ kind: "ok" | "error"; text: string } | null>(null);
  if (loading || !draft) return <Loading />;
  const save = async () => {
    try {
      setDraft(await api.saveSettings({ sla: draft.sla }));
      setMessage({ kind: "ok", text: "SLA targets saved." });
    } catch (e) {
      setMessage({ kind: "error", text: `Could not save (${(e as Error).message}).` });
    }
  };
  return (
    <div className="space-y-6">
      <PageHeader title="Settings" subtitle="Fix-by targets used for due dates, overdue counts and reports.">
        <button className={btnPrimary} onClick={() => void save()}>Save</button>
      </PageHeader>
      {message && <Notice kind={message.kind}>{message.text}</Notice>}
      <div className={`${card} space-y-4`}>
        <h2 className="text-sm font-semibold text-white">Remediation SLA (days from discovery)</h2>
        <div className="grid gap-4 sm:grid-cols-5">
          {["critical", "high", "medium", "low", "info"].map((sev) => (
            <Field key={sev} label={sev}>
              <input className={inputCls} type="number" min={1} max={3650} value={draft.sla[sev] ?? ""} onChange={(e) => setDraft({ ...draft, sla: { ...draft.sla, [sev]: Number(e.target.value) } })} />
            </Field>
          ))}
        </div>
      </div>
      <div className={`${card} text-sm text-[#888]`}>
        Branding and asset names are edited on the Reports and Assets pages. All workspace data is stored in <code className="rounded bg-[#1a1a1a] px-1.5 py-0.5">~/.stryx/workspace</code> and triage state lives next to each run.
      </div>
    </div>
  );
}
