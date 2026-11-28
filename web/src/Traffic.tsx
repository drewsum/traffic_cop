import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { data, qs, type RequestRow } from "./api";
import { LanTraffic } from "./Lan";
import { FindingLine, IpLink, Verdict, ago, setQuery, statusClass, when, type Route } from "./util";

const PAGE = 100;
const HOURS: [string, string][] = [
  ["1", "Last hour"],
  ["24", "Last 24 h"],
  ["168", "Last 7 days"],
  ["720", "Last 30 days"],
];
const TEXT_FIELDS = ["ip", "country", "host", "path", "status"] as const;
type Filters = Record<(typeof TEXT_FIELDS)[number] | "hours" | "method" | "verdict", string>;

function fromRoute(route: Route): Filters {
  const g = (k: string) => route.query.get(k) ?? "";
  return {
    hours: HOURS.some(([h]) => h === g("hours")) ? g("hours") : "24",
    ip: g("ip"),
    country: g("country"),
    host: g("host"),
    path: g("path"),
    status: g("status"),
    method: g("method"),
    verdict: g("verdict"),
  };
}

/** The API's query string; "since" is worked out when it's asked for. */
function apiQuery(f: Filters, extra: Record<string, string | number> = {}) {
  const { hours, ...rest } = f;
  const since = new Date(Date.now() - Number(hours) * 3600_000).toISOString();
  return qs({ since, ...rest, ...extra });
}

export function TrafficTable({ rows, showIp = true }: { rows: (RequestRow & { verdict?: string | null })[]; showIp?: boolean }) {
  if (!rows.length) return <p className="muted empty">No requests match.</p>;
  return (
    <div className="table-wrap">
      <table className="stack traffic">
        <thead>
          <tr>
            <th>Request</th>
            <th>Time</th>
            {showIp && <th>Client</th>}
            <th>Status</th>
            <th>Count</th>
            <th>User agent</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i}>
              <td className="wrap-anywhere">
                <span className="method">{r.method}</span> <span className="mono">{r.host}{r.path}</span>
              </td>
              <td title={when(r.minute)} className="nowrap">
                {new Date(r.minute).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })}
              </td>
              {showIp && (
                <td className="nowrap">
                  <IpLink ip={r.ip} /> <span className="muted small">{r.country ?? ""}</span>
                  {r.verdict && <Verdict verdict={r.verdict} />}
                </td>
              )}
              <td data-label="status" className={statusClass(r.status)}>
                {r.status}
              </td>
              <td data-label="×">{r.count.toLocaleString()}</td>
              <td className="ua small muted" title={r.ua}>
                {r.ua || "(none)"}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function Traffic({ route }: { route: Route }) {
  const lan = route.query.get("tab") === "lan";
  return (
    <div className="page">
      <div className="segmented source-tabs" role="tablist" aria-label="Traffic source">
        <button type="button" role="tab" className={lan ? undefined : "on"} aria-selected={!lan} onClick={() => setQuery("/traffic", {})}>
          Internet (Cloudflare)
        </button>
        <button type="button" role="tab" className={lan ? "on" : undefined} aria-selected={lan} onClick={() => setQuery("/traffic", { tab: "lan" })}>
          LAN
        </button>
      </div>
      {lan ? <LanTraffic /> : <InternetTraffic route={route} />}
    </div>
  );
}

function InternetTraffic({ route }: { route: Route }) {
  const [filters, setFilters] = useState<Filters>(() => fromRoute(route));
  const [draft, setDraft] = useState<Filters>(filters);
  const [offset, setOffset] = useState(0);
  const q = useQuery({
    queryKey: ["traffic", filters, offset],
    queryFn: () => data.traffic(apiQuery(filters, { limit: PAGE, offset })),
    placeholderData: keepPreviousData,
  });

  const apply = (next: Filters) => {
    setFilters(next);
    setDraft(next);
    setOffset(0);
    setQuery("/traffic", { ...next, hours: next.hours === "24" ? "" : next.hours });
  };
  const submit = (e: FormEvent) => {
    e.preventDefault();
    apply(draft);
  };
  const active = TEXT_FIELDS.some((k) => filters[k]) || filters.method || filters.verdict;
  const total = q.data?.total ?? 0;

  return (
    <>
      <form className="card filters-form" onSubmit={submit}>
        <div className="filter-grid">
          <label>
            Time
            <select value={draft.hours} onChange={(e) => apply({ ...draft, hours: e.target.value })}>
              {HOURS.map(([h, l]) => (
                <option key={h} value={h}>
                  {l}
                </option>
              ))}
            </select>
          </label>
          <label>
            IP or CIDR
            <input value={draft.ip} placeholder="203.0.113.0/24" onChange={(e) => setDraft({ ...draft, ip: e.target.value })} />
          </label>
          <label>
            Country
            <input value={draft.country} placeholder="DE" maxLength={8} onChange={(e) => setDraft({ ...draft, country: e.target.value })} />
          </label>
          <label>
            Hostname
            <input value={draft.host} placeholder="part of it" onChange={(e) => setDraft({ ...draft, host: e.target.value })} />
          </label>
          <label>
            Path
            <input value={draft.path} placeholder="/wp-login" onChange={(e) => setDraft({ ...draft, path: e.target.value })} />
          </label>
          <label>
            Status
            <input value={draft.status} placeholder="404 or 4xx" maxLength={3} onChange={(e) => setDraft({ ...draft, status: e.target.value })} />
          </label>
          <label>
            Method
            <select value={draft.method} onChange={(e) => apply({ ...draft, method: e.target.value })}>
              <option value="">Any</option>
              {["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"].map((m) => (
                <option key={m}>{m}</option>
              ))}
            </select>
          </label>
          <label>
            Verdict
            <select value={draft.verdict} onChange={(e) => apply({ ...draft, verdict: e.target.value })}>
              <option value="">Any client</option>
              <option value="flagged">Flagged (any finding)</option>
              <option value="malicious">Malicious</option>
              <option value="suspicious">Suspicious</option>
            </select>
          </label>
        </div>
        <div className="row">
          <button type="submit">Search</button>
          {active && (
            <button
              type="button"
              className="plain"
              onClick={() => apply({ hours: filters.hours, ip: "", country: "", host: "", path: "", status: "", method: "", verdict: "" })}
            >
              Clear filters
            </button>
          )}
          <span className="count muted">
            {q.data && `${total.toLocaleString()} rows · ${q.data.requests.toLocaleString()} requests`}
          </span>
          <span className="links small">
            <a href={`/api/traffic/export?${apiQuery(filters, { format: "csv" })}`} download>
              Export CSV
            </a>
            <a href={`/api/traffic/export?${apiQuery(filters, { format: "json" })}`} download>
              JSON
            </a>
          </span>
        </div>
      </form>

      {q.error && <p className="error">{q.error.message}</p>}
      {q.data && <TrafficTable rows={q.data.items} />}
      {total > PAGE && (
        <div className="row pager">
          <button type="button" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>
            Newer
          </button>
          <span className="muted small">
            {(offset + 1).toLocaleString()}–{Math.min(offset + PAGE, total).toLocaleString()} of {total.toLocaleString()}
          </span>
          <button type="button" disabled={offset + PAGE >= total} onClick={() => setOffset(offset + PAGE)}>
            Older
          </button>
        </div>
      )}
      <p className="muted small">
        One row per client, request and minute. Counts are Cloudflare's estimates; exports hold at most 100,000 rows.
      </p>
    </>
  );
}

/** Block or allow an IP (or a finding's subject), with a reason. */
export function ListActions({ network, reason }: { network: string; reason: string }) {
  const client = useQueryClient();
  const lists = useQuery({ queryKey: ["blocklist"], queryFn: data.blocklist });
  const allow = useQuery({ queryKey: ["allowlist"], queryFn: data.allowlist });
  const done = () => {
    void client.invalidateQueries({ queryKey: ["blocklist"] });
    void client.invalidateQueries({ queryKey: ["allowlist"] });
  };
  const block = useMutation({ mutationFn: () => data.block({ network, reason }), onSuccess: done });
  const allowIt = useMutation({ mutationFn: () => data.allow({ network, note: reason }), onSuccess: done });
  const blocked = lists.data?.entries.find((e) => e.network === network);
  const allowed = allow.data?.find((a) => a.network === network);
  const error = block.error ?? allowIt.error;
  return (
    <div className="actions">
      {blocked ? (
        <span className="tag bad">blocklisted ({blocked.source})</span>
      ) : (
        <button type="button" onClick={() => block.mutate()} disabled={block.isPending}>
          Block
        </button>
      )}
      {allowed ? (
        <span className="tag">allowlisted</span>
      ) : (
        <button type="button" onClick={() => allowIt.mutate()} disabled={allowIt.isPending}>
          Allow
        </button>
      )}
      {error && <span className="error small">{error.message}</span>}
    </div>
  );
}

export function IpDetail({ ip }: { ip: string }) {
  const info = useQuery({ queryKey: ["ip", ip], queryFn: () => data.ip(ip) });
  const found = useQuery({ queryKey: ["findings", "ip", ip], queryFn: () => data.findings(qs({ kind: "ip", q: ip })) });
  const recent = useQuery({ queryKey: ["traffic", "ip", ip], queryFn: () => data.traffic(qs({ ip, limit: 100 })) });
  const i = info.data;
  const mine = found.data?.items.filter((f) => f.subject === ip) ?? [];
  return (
    <div className="page detail">
      <a href="#/traffic" className="back">
        ← Traffic
      </a>
      <div className="detail-head">
        <h1 className="mono">{ip}</h1>
        <ListActions network={ip} reason={mine[0]?.summary ?? "From the traffic log"} />
      </div>
      {info.error && <p className="error">{info.error.message}</p>}
      {i && (
        <div className="grid">
          <section className="card">
            <h2>Who</h2>
            <dl className="facts">
              <div>
                <dt>Country</dt>
                <dd>{i.country ?? "unknown"}</dd>
              </div>
              <div>
                <dt>Network</dt>
                <dd>{i.asn ? `AS${i.asn} ${i.asn_org ?? ""}` : "unknown"}</dd>
              </div>
              <div>
                <dt>Threat feeds</dt>
                <dd>
                  {i.feeds.length ? i.feeds.map((f) => <span key={f} className="tag bad">{f}</span>) : "on none"}
                  {i.tor && <span className="tag warn">Tor exit</span>}
                </dd>
              </div>
              <div>
                <dt>AbuseIPDB</dt>
                <dd>
                  {i.abuse ? (
                    <>
                      {i.abuse.score}% confidence, {i.abuse.reports.toLocaleString()} reports from {i.abuse.users} users
                      <span className="block sub">
                        {[i.abuse.usage, i.abuse.isp, i.abuse.domain].filter(Boolean).join(" · ")} · checked {ago(i.abuse.checked_at)}
                      </span>
                    </>
                  ) : (
                    <span className="muted">not looked up</span>
                  )}
                </dd>
              </div>
            </dl>
          </section>
          <section className="card">
            <h2>Activity</h2>
            <dl className="facts">
              <div>
                <dt>Requests</dt>
                <dd>{i.requests.toLocaleString()} (retained window)</dd>
              </div>
              <div>
                <dt>First seen</dt>
                <dd>{when(i.first_seen) || "never"}</dd>
              </div>
              <div>
                <dt>Last seen</dt>
                <dd>{i.last_seen ? `${when(i.last_seen)} (${ago(i.last_seen)})` : "never"}</dd>
              </div>
              <div>
                <dt>Cloudflare</dt>
                <dd>{i.security_events.toLocaleString()} security events</dd>
              </div>
              <div>
                <dt>Hostnames</dt>
                <dd>
                  {i.hosts.length
                    ? i.hosts.map((h) => (
                        <span key={h.host} className="block mono small">
                          {h.host} <span className="muted">{h.requests.toLocaleString()}</span>
                        </span>
                      ))
                    : "none"}
                </dd>
              </div>
            </dl>
          </section>
        </div>
      )}
      <section className="card">
        <h2>Findings</h2>
        {mine.length ? (
          <ul className="timeline">
            {mine.map((f) => (
              <FindingLine key={f.id} f={f} />
            ))}
          </ul>
        ) : (
          <p className="muted">None.</p>
        )}
      </section>
      <section>
        <div className="card-head">
          <h2 className="section-title">Latest requests</h2>
          <a className="small" href={`#/traffic?hours=720&ip=${encodeURIComponent(ip)}`}>
            Search all
          </a>
        </div>
        {recent.data && <TrafficTable rows={recent.data.items} showIp={false} />}
        {recent.data && recent.data.total > 100 && (
          <p className="muted small">The newest 100 of {recent.data.total.toLocaleString()} rows.</p>
        )}
      </section>
    </div>
  );
}
