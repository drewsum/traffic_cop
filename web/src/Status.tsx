import { useQuery } from "@tanstack/react-query";
import { data } from "./api";
import { ago, when } from "./util";

const STATUS_CLASS: Record<string, string> = {
  ok: "pill ok",
  warning: "pill warn",
  error: "pill bad",
  disabled: "pill muted-pill",
};

const CHECK_NAMES: Record<string, string> = {
  cloudflare: "Cloudflare traffic",
  tunnels: "Tunnels",
  docker: "Docker",
  wan: "WAN check",
  lan_scan: "LAN scan",
  geoip: "GeoIP",
  feeds: "Threat feeds",
  abuseipdb: "AbuseIPDB",
  detection: "Detection",
  blocklist: "Blocklist",
  block_sync: "Cloudflare list sync",
  retention: "Retention",
  backup: "Backup",
};

export function Status() {
  const checks = useQuery({ queryKey: ["status"], queryFn: data.status });
  const intel = useQuery({ queryKey: ["intel"], queryFn: data.intel });
  const cursors = useQuery({ queryKey: ["cursors"], queryFn: data.cursors });
  const problems = checks.data?.filter((c) => c.status === "warning" || c.status === "error") ?? [];
  const a = intel.data?.abuseipdb;

  return (
    <div className="page">
      <section className="card">
        <div className="card-head">
          <h2>Health checks</h2>
          {checks.data && (
            <span className={problems.length ? "pill bad" : "pill ok"}>
              {problems.length ? `${problems.length} need attention` : "all healthy"}
            </span>
          )}
        </div>
        {checks.error && <p className="error">{checks.error.message}</p>}
        {checks.data && !checks.data.length && <p className="muted">No checks have run yet. Is the watcher running?</p>}
        {checks.data && checks.data.length > 0 && (
          <table className="stack">
            <thead>
              <tr>
                <th>Check</th>
                <th>Status</th>
                <th>Message</th>
                <th>Checked</th>
              </tr>
            </thead>
            <tbody>
              {checks.data.map((c) => (
                <tr key={c.name}>
                  <td>{CHECK_NAMES[c.name] ?? c.name}</td>
                  <td>
                    <span className={STATUS_CLASS[c.status] ?? "pill muted-pill"}>{c.status}</span>
                  </td>
                  <td className="small wrap-anywhere">
                    {c.message}
                    {c.problem_since && <span className="block sub">since {when(c.problem_since)}</span>}
                  </td>
                  <td className="small" title={when(c.checked_at)} data-label="checked">
                    {ago(c.checked_at)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <div className="grid">
        <section className="card">
          <h2>Cloudflare poll</h2>
          {cursors.data && !cursors.data.length && <p className="muted">Nothing pulled yet.</p>}
          {cursors.data && cursors.data.length > 0 && (
            <dl className="facts">
              {cursors.data.map((c) => (
                <div key={c.zone_id + c.dataset}>
                  <dt>{c.dataset.replace(/_/g, " ")}</dt>
                  <dd title={`zone ${c.zone_id}`}>
                    up to {when(c.synced_until)}
                    <span className="block sub">polled {ago(c.updated_at)}</span>
                  </dd>
                </div>
              ))}
            </dl>
          )}
        </section>
        <section className="card">
          <h2>AbuseIPDB</h2>
          {a &&
            (a.enabled ? (
              <>
                <p>
                  {a.used_today.toLocaleString()} of {a.daily_limit.toLocaleString()} lookups used today
                </p>
                <div className="meter" role="meter" aria-valuemin={0} aria-valuemax={a.daily_limit} aria-valuenow={a.used_today} aria-label="AbuseIPDB lookups used today">
                  <span style={{ width: `${Math.min(100, (a.used_today / Math.max(1, a.daily_limit)) * 100)}%` }} />
                </div>
                {a.paused_until && <p className="small error">Paused until {when(a.paused_until)} (rate limited).</p>}
              </>
            ) : (
              <p className="muted small">Off. Set TCOP_ABUSEIPDB_API_KEY to look up IPs that look bad.</p>
            ))}
          {intel.data && <p className="muted small">{intel.data.ips_known.toLocaleString()} IPs with GeoIP or AbuseIPDB details.</p>}
        </section>
      </div>

      <section className="card">
        <h2>Threat feeds</h2>
        {intel.data && !intel.data.feeds.length && <p className="muted">Not downloaded yet.</p>}
        {intel.data && intel.data.feeds.length > 0 && (
          <table className="stack">
            <thead>
              <tr>
                <th>Feed</th>
                <th>Kind</th>
                <th>Entries</th>
                <th>Last refresh</th>
                <th>Problem</th>
              </tr>
            </thead>
            <tbody>
              {intel.data.feeds.map((f) => (
                <tr key={f.name}>
                  <td className="mono">{f.name}</td>
                  <td>
                    <span className={f.kind === "tor" ? "tag warn" : "tag bad"}>{f.kind}</span>
                  </td>
                  <td data-label="entries">{f.entries.toLocaleString()}</td>
                  <td className="small" title={when(f.ok_at)} data-label="refreshed">
                    {f.ok_at ? ago(f.ok_at) : "never"}
                  </td>
                  <td className="small error">{f.error ?? ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <section className="card">
        <h2>Notifications</h2>
        <p className="muted small">Email alerts arrive with the next milestone (M7), with their log and a "send test" button here.</p>
      </section>
    </div>
  );
}
