import { useEffect, useState, type ReactNode } from "react";
import type { Sev } from "@/data/workspaceApi";

export const SEV_HEX: Record<string, string> = {
  critical: "#dc2626",
  high: "#ea580c",
  medium: "#ca8a04",
  low: "#2563eb",
  info: "#64748b",
};

export const card = "rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] p-5";
export const inputCls =
  "w-full rounded-lg border border-[#333] bg-black px-3 py-2 text-sm text-white placeholder-[#555] outline-none focus:border-[#666]";
export const btnPrimary =
  "inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-white px-3.5 py-2 text-sm font-semibold text-black transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-40";
export const btnGhost =
  "inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-[#333] px-3 py-1.5 text-sm text-[#ccc] transition-colors hover:border-[#555] hover:text-white disabled:cursor-not-allowed disabled:opacity-40";

export function PageHeader({ title, subtitle, children }: { title: string; subtitle?: string; children?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 className="text-2xl font-semibold text-white">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-[#888]">{subtitle}</p>}
      </div>
      {children && <div className="flex items-center gap-2">{children}</div>}
    </div>
  );
}

export function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return (
    <label className="block space-y-1.5">
      <span className="text-xs font-medium uppercase tracking-wide text-[#888]">{label}</span>
      {children}
      {hint && <span className="block text-xs text-[#555]">{hint}</span>}
    </label>
  );
}

export function SevPill({ severity }: { severity: Sev | string }) {
  const color = SEV_HEX[severity] ?? SEV_HEX.info;
  return (
    <span
      className="rounded-full border px-2 py-0.5 text-xs font-semibold capitalize"
      style={{ color, borderColor: `${color}66`, background: `${color}14` }}
    >
      {severity}
    </span>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className={`${card} p-8 text-center text-sm text-[#888]`}>{children}</div>;
}

export function Notice({ kind, children }: { kind: "ok" | "error"; children: ReactNode }) {
  const tone = kind === "ok" ? "border-emerald-500/30 bg-emerald-500/5 text-emerald-300" : "border-red-500/30 bg-red-500/5 text-red-300";
  return <div className={`rounded-lg border px-4 py-2.5 text-sm ${tone}`}>{children}</div>;
}

export function Stat({ label, value, sub, color }: { label: string; value: ReactNode; sub?: string; color?: string }) {
  return (
    <div className={card}>
      <p className="text-xs font-medium uppercase tracking-wide text-[#888]">{label}</p>
      <p className="mt-2 text-3xl font-semibold tabular-nums" style={{ color: color ?? "#fff" }}>
        {value}
      </p>
      {sub && <p className="mt-1 text-xs text-[#666]">{sub}</p>}
    </div>
  );
}

export function useAsync<T>(load: () => Promise<T>, deps: unknown[]): {
  data: T | null;
  error: string | null;
  loading: boolean;
  reload: () => void;
} {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [tick, setTick] = useState(0);
  useEffect(() => {
    let live = true;
    setLoading(true);
    load()
      .then((value) => {
        if (live) {
          setData(value);
          setError(null);
        }
      })
      .catch((e: unknown) => live && setError(e instanceof Error ? e.message : "failed"))
      .finally(() => live && setLoading(false));
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tick]);
  return { data, error, loading, reload: () => setTick((t) => t + 1) };
}

export function Loading() {
  return (
    <div className="p-10 text-center">
      <div className="mx-auto h-6 w-6 animate-spin rounded-full border-2 border-[#333] border-t-white" />
    </div>
  );
}
