import { api, saveBlob } from "@/data/workspaceApi";
import { btnGhost, card, Empty, Loading, Notice, PageHeader, useAsync } from "@/views/ui";

export default function ScanAssets({ run }: { run: string | null }) {
  const { data, error, loading, reload } = useAsync(() => api.scanAssets(run), [run]);

  const exportInventory = () => {
    if (!data) return;
    saveBlob(
      new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }),
      `${data.run}-assets.json`,
    );
  };

  return (
    <section className="space-y-4">
      <PageHeader
        title="Scan assets"
        subtitle="Hosts, services and endpoints with HTTP responses in this scan’s saved evidence."
      >
        <button className={btnGhost} onClick={reload} disabled={loading}>Refresh</button>
        <button className={btnGhost} onClick={exportInventory} disabled={!data || loading}>Export JSON</button>
      </PageHeader>
      {error && <Notice kind="error">{error}</Notice>}
      {loading && !data && <Loading />}
      {data && data.hosts.length === 0 && <Empty>No HTTP responses were saved in the scan evidence.</Empty>}
      {data?.hosts.map(({ host, services }) => (
        <details key={host} className={card} open>
          <summary className="cursor-pointer font-semibold">{host} <span className="text-sm font-normal text-[#aaa]">({services.length})</span></summary>
          <ul className="ml-3 mt-3 space-y-3 border-l border-[#333] pl-4">
            {services.map(({ origin, endpoints }) => (
              <li key={origin}>
                <details>
                  <summary className="cursor-pointer break-all text-sm text-[#ddd]">{origin} ({endpoints.length})</summary>
                  <ul className="ml-3 mt-2 space-y-2 border-l border-[#333] pl-4">
                    {endpoints.map(({ path, method, statuses, sources }) => (
                      <li key={`${method} ${path}`} className="break-all text-sm">
                        <span className="font-mono text-[#ddd]">{method} {path}</span>{" "}
                        <span className="text-emerald-400">{statuses.join(", ")}</span>{" "}
                        <span className="text-[#aaa]">{sources.join(", ")}</span>
                      </li>
                    ))}
                  </ul>
                </details>
              </li>
            ))}
          </ul>
        </details>
      ))}
      {!!data?.reported_only.length && (
        <details className={card}>
          <summary className="cursor-pointer font-semibold">Reported URLs with unconfirmed reachability ({data.reported_only.length})</summary>
          <ul className="mt-3 space-y-2">
            {data.reported_only.map(({ url, source }) => (
              <li key={`${source} ${url}`} className="break-all text-sm text-[#aaa]">{url} · {source}</li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}
