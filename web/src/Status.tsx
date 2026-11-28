import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { data, notifyApi } from "./api";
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
  cloudflared: "cloudflared",
  access: "Cloudflare Access",
  sensor: "LAN sensor",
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

      <Notifications />
    </div>
  );
}

function Notifications() {
  const client = useQueryClient();
  const q = useQuery({ queryKey: ["notify"], queryFn: notifyApi.status });
  const test = useMutation({
    mutationFn: notifyApi.test,
    onSettled: () => void client.invalidateQueries({ queryKey: ["notify"] }),
  });
  const n = q.data;
  return (
    <section className="card">
      <div className="card-head">
        <h2>Notifications</h2>
        {n?.configured && (
          <button type="button" onClick={() => test.mutate()} disabled={test.isPending}>
            {test.isPending ? "Sending…" : "Send a test"}
          </button>
        )}
      </div>
      {q.error && <p className="error">{q.error.message}</p>}
      {n && !n.configured && (
        <p className="muted small">Off. Set TCOP_APPRISE_URLS (for email, mailto://you:app-password@gmail.com) to get alerts.</p>
      )}
      {n?.configured && (
        <p className="small">
          To {n.services} service{n.services === 1 ? "" : "s"}: findings that are {n.min_verdict === "malicious" ? "malicious" : "suspicious or worse"},{" "}
          {n.exposure === "off" ? "no exposure changes" : `exposure changes at ${n.exposure} or worse`}, and health problems; at most{" "}
          {n.max_per_hour} an hour.{" "}
          {n.digest ? `A daily digest at ${String(n.digest_hour).padStart(2, "0")}:00${n.digest_last ? `, last sent ${ago(n.digest_last)}` : ""}.` : "No daily digest (TCOP_NOTIFY_DIGEST)."}
          {!n.links && <span className="muted"> Set TCOP_PUBLIC_URL so messages link back here.</span>}
        </p>
      )}
      {test.data && (
        <p className={test.data.ok ? "small" : "error small"}>{test.data.ok ? "Sent. Check your inbox." : `Failed: ${test.data.error}`}</p>
      )}
      {test.error && <p className="error small">{test.error.message}</p>}
      {n && n.recent.length > 0 && (
        <ul className="timeline notifications">
          {n.recent.map((m) => (
            <li key={m.id}>
              <details>
                <summary>
                  <time title={when(m.created_at)}>{ago(m.created_at)}</time>
                  <span className={m.ok ? "tag quiet" : "tag bad"}>{m.ok ? m.kind : `${m.kind} failed`}</span> {m.title}
                </summary>
                {m.error && <p className="error small">{m.error}</p>}
                <pre className="small">{m.body}</pre>
              </details>
            </li>
          ))}
        </ul>
      )}
      {n?.configured && !n.recent.length && <p className="muted small">Nothing sent yet.</p>}
    </section>
  );
}
