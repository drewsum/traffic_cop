import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { data, qs, type FindingDetail, type RuleEvidence } from "./api";
import { ListActions, TrafficTable } from "./Traffic";
import { IpLink, Verdict, ago, setQuery, when, type Route } from "./util";

const PAGE = 50;

const RULE_NAMES: Record<string, string> = {
  feed_hit: "Threat feed",
  abuseipdb: "AbuseIPDB",
  exploit_path: "Exploit paths",
  scanner_ua: "Scanner user agent",
  brute_force: "Brute force",
  enumeration: "Enumeration",
  geo: "Country",
  volume_spike: "Traffic spike",
  unknown_host: "Unknown hostname",
  cf_blocked: "Cloudflare blocked",
  lan_new_device: "New LAN device",
  lan_port_scan: "LAN port scan",
  lan_brute_force: "LAN brute force",
  lan_spike: "LAN traffic spike",
  outbound_bad_ip: "Outbound to a bad IP",
};
const LAN_KINDS = ["lan", "lan_port", "outbound"];

function Status({ status }: { status: string }) {
  return <span className={status === "open" ? "tag" : "tag quiet"}>{status}</span>;
}

export function Threats({ route }: { route: Route }) {
  const g = (k: string) => route.query.get(k) ?? "";
  const [f, setF] = useState({ status: g("status") || "open", verdict: g("verdict"), kind: g("kind"), q: g("q") });
  const [search, setSearch] = useState(f.q);
  const [offset, setOffset] = useState(0);
  const list = useQuery({
    queryKey: ["findings", f, offset],
    queryFn: () =>
      data.findings(qs({ status: f.status === "all" ? "" : f.status, verdict: f.verdict, kind: f.kind, q: f.q, limit: PAGE, offset })),
    placeholderData: keepPreviousData,
  });
  const update = (next: typeof f) => {
    setF(next);
    setOffset(0);
    setQuery("/threats", { ...next, status: next.status === "open" ? "" : next.status });
  };
  const total = list.data?.total ?? 0;

  return (
    <div className="page">
      <div className="toolbar">
        <select aria-label="Status" value={f.status} onChange={(e) => update({ ...f, status: e.target.value })}>
          <option value="open">Open</option>
          <option value="acknowledged">Acknowledged</option>
          <option value="all">All</option>
        </select>
        <select aria-label="Verdict" value={f.verdict} onChange={(e) => update({ ...f, verdict: e.target.value })}>
          <option value="">Any verdict</option>
          <option value="malicious">Malicious</option>
          <option value="suspicious">Suspicious</option>
        </select>
        <select aria-label="Kind" value={f.kind} onChange={(e) => update({ ...f, kind: e.target.value })}>
          <option value="">Every kind</option>
          <option value="ip">IPs</option>
          <option value="host">Hostnames (traffic spikes)</option>
          <option value="lan">LAN devices</option>
          <option value="lan_port">NAS ports (LAN spikes)</option>
          <option value="outbound">Outbound from the NAS</option>
        </select>
        <form
          className="search"
          onSubmit={(e) => {
            e.preventDefault();
            update({ ...f, q: search.trim() });
          }}
        >
          <input
            type="search"
            aria-label="Search"
            placeholder="IP or hostname, then Enter"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            style={{ width: "100%", boxSizing: "border-box" }}
          />
        </form>
        <span className="count muted">{list.data && `${total.toLocaleString()} findings`}</span>
      </div>
      {list.error && <p className="error">{list.error.message}</p>}
      {list.data && (
        <div className="table-wrap">
          {list.data.items.length ? (
            <table className="stack">
              <thead>
                <tr>
                  <th>Subject</th>
                  <th>Verdict</th>
                  <th>Score</th>
                  <th>Why</th>
                  <th>Status</th>
                  <th>Last seen</th>
                </tr>
              </thead>
              <tbody>
                {list.data.items.map((x) => (
                  <tr key={x.id}>
                    <td>
                      <a className="mono" href={`#/threats/${x.id}`}>
                        {x.subject}
                      </a>
                      {x.reopened > 0 && <span className="tag quiet">reopened {x.reopened}×</span>}
                    </td>
                    <td>
                      <Verdict verdict={x.verdict} />
                    </td>
                    <td data-label="score">{x.score}</td>
                    <td className="small">{x.summary}</td>
                    <td>
                      <Status status={x.status} />
                    </td>
                    <td title={when(x.last_seen)} className="small">
                      {ago(x.last_seen)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <p className="muted empty">{f.status === "open" ? "Nothing open. All clear." : "No findings match."}</p>
          )}
        </div>
      )}
      {total > PAGE && (
        <div className="row pager">
          <button type="button" disabled={offset === 0} onClick={() => setOffset(offset - PAGE)}>
            Newer
          </button>
          <span className="muted small">
            {offset + 1}–{Math.min(offset + PAGE, total)} of {total}
          </span>
          <button type="button" disabled={offset + PAGE >= total} onClick={() => setOffset(offset + PAGE)}>
            Older
          </button>
        </div>
      )}
      <p className="muted small">
        Scores add up over a sliding window: 40 is suspicious, 100 malicious. Malicious IPs go on the blocklist by themselves.
      </p>
    </div>
  );
}

function show(v: unknown): string {
  if (v === null || v === undefined) return "";
  if (typeof v === "number") return Number.isInteger(v) ? v.toLocaleString() : v.toFixed(1);
  if (typeof v === "string") return /^\d{4}-\d\d-\d\dT/.test(v) ? when(v) : v;
  if (Array.isArray(v)) return v.map(show).join(", ");
  if (typeof v === "object")
    return Object.entries(v as Record<string, unknown>)
      .map(([k, x]) => `${k.replace(/_/g, " ")} ${show(x)}`)
      .join(" · ");
  return String(v);
}

function Details({ details }: { details: Record<string, unknown> | null }) {
  if (!details || !Object.keys(details).length) return null;
  return (
    <dl className="facts evidence-details">
      {Object.entries(details).map(([k, v]) => (
        <div key={k}>
          <dt>{k.replace(/_/g, " ")}</dt>
          <dd className="small">
            {Array.isArray(v) && v.some((x) => typeof x === "object" && x !== null)
              ? v.map((x, i) => (
                  <span key={i} className="block">
                    {show(x)}
                  </span>
                ))
              : show(v)}
          </dd>
        </div>
      ))}
    </dl>
  );
}

function Rule({ r }: { r: RuleEvidence }) {
  return (
    <li className="rule">
      <div className="rule-head">
        <strong>{RULE_NAMES[r.rule] ?? r.rule}</strong>
        <span className="points">+{r.points}</span>
      </div>
      <p>{r.summary}</p>
      <Details details={r.details} />
    </li>
  );
}

function Evidence({ f }: { f: FindingDetail }) {
  const e = f.evidence;
  return (
    <section className="card">
      <h2>Evidence</h2>
      <ul className="rules">{(e.rules ?? []).map((r, i) => <Rule key={i} r={r} />)}</ul>
      <dl className="facts">
        {e.window && (
          <div>
            <dt>Window</dt>
            <dd>
              {when(e.window.since)} – {when(e.window.until)}
            </dd>
          </div>
        )}
        {e.requests !== undefined && (
          <div>
            <dt>Requests</dt>
            <dd>{e.requests.toLocaleString()}</dd>
          </div>
        )}
        {!!e.hosts?.length && (
          <div>
            <dt>Hostnames</dt>
            <dd className="mono small">{e.hosts.map(String).join(", ")}</dd>
          </div>
        )}
        {!!e.countries?.length && (
          <div>
            <dt>Countries</dt>
            <dd>{e.countries.join(", ")}</dd>
          </div>
        )}
        {e.name && (
          <div>
            <dt>Name</dt>
            <dd className="mono small">{e.name}</dd>
          </div>
        )}
        {e.connections !== undefined && (
          <div>
            <dt>Connections</dt>
            <dd>{e.connections.toLocaleString()}</dd>
          </div>
        )}
        {!!e.ports?.length && (
          <div>
            <dt>Ports</dt>
            <dd className="mono small">{e.ports.join(", ")}</dd>
          </div>
        )}
      </dl>
    </section>
  );
}

export function FindingPage({ id }: { id: number }) {
  const client = useQueryClient();
  const q = useQuery({ queryKey: ["finding", id], queryFn: () => data.finding(id) });
  const ack = useMutation({
    mutationFn: () => data.ack(id),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["finding", id] });
      void client.invalidateQueries({ queryKey: ["findings"] });
      void client.invalidateQueries({ queryKey: ["live"] });
      void client.invalidateQueries({ queryKey: ["dashboard"] });
    },
  });
  const f = q.data;
  return (
    <div className="page detail">
      <a href="#/threats" className="back">
        ← Threats
      </a>
      {q.error && <p className="error">{q.error.message}</p>}
      {f && (
        <>
          <div className="detail-head">
            <div>
              <h1 className="mono">{f.subject}</h1>
              <div className="sub">
                <Verdict verdict={f.verdict} /> score {f.score} · <Status status={f.status} /> · opened {when(f.opened_at)}
                {f.acked_at && ` · acknowledged ${ago(f.acked_at)}`}
                {f.reopened > 0 && ` · reopened ${f.reopened}×`}
              </div>
            </div>
            <div className="actions">
              {f.status === "open" && (
                <button type="button" onClick={() => ack.mutate()} disabled={ack.isPending}>
                  Acknowledge
                </button>
              )}
              {f.kind === "ip" && <ListActions network={f.subject} reason={f.summary || `Finding ${f.id}`} />}
            </div>
          </div>
          {ack.error && <p className="error">{ack.error.message}</p>}
          {(f.kind === "ip" || f.kind === "outbound") && (
            <p className="small">
              <IpLink ip={f.subject} />: everything known about this IP.
            </p>
          )}
          <Evidence f={f} />
          {LAN_KINDS.includes(f.kind) ? (
            <p className="small">
              Its connections are on the <a href="#/traffic?tab=lan">Traffic page's LAN tab</a>. LAN devices are never put on
              the Cloudflare blocklist.
            </p>
          ) : (
            <section>
              <h2 className="section-title">{f.kind === "ip" ? "Its requests" : "Requests to this hostname"}</h2>
              <TrafficTable rows={f.requests} showIp={f.kind !== "ip"} />
              {f.requests.length >= 200 && <p className="muted small">The newest 200.</p>}
            </section>
          )}
        </>
      )}
    </div>
  );
}
