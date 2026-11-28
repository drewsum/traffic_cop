import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { data, type AllowEntry, type BlockEntry } from "./api";
import { ago, when } from "./util";

const ALLOW_SOURCE: Record<AllowEntry["source"], string> = {
  list: "",
  settings: "TCOP_ALLOW_IPS",
  wan: "your WAN IP",
};

function useInvalidate() {
  const client = useQueryClient();
  return () => {
    void client.invalidateQueries({ queryKey: ["blocklist"] });
    void client.invalidateQueries({ queryKey: ["allowlist"] });
  };
}

function AddBlock() {
  const done = useInvalidate();
  const [network, setNetwork] = useState("");
  const [reason, setReason] = useState("");
  const [days, setDays] = useState("");
  const add = useMutation({
    mutationFn: () => data.block({ network, reason, expires_days: days ? Number(days) : null }),
    onSuccess: () => {
      setNetwork("");
      setReason("");
      setDays("");
      done();
    },
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    add.mutate();
  };
  return (
    <form className="row rule-form" onSubmit={submit}>
      <input aria-label="IP or CIDR to block" placeholder="IP or CIDR" value={network} onChange={(e) => setNetwork(e.target.value)} required />
      <input aria-label="Reason" placeholder="Reason (optional)" value={reason} onChange={(e) => setReason(e.target.value)} />
      <select aria-label="Expires" value={days} onChange={(e) => setDays(e.target.value)}>
        <option value="">Never expires</option>
        <option value="1">1 day</option>
        <option value="7">7 days</option>
        <option value="30">30 days</option>
        <option value="90">90 days</option>
      </select>
      <button type="submit" disabled={!network.trim() || add.isPending}>
        Block
      </button>
      {add.error && <p className="error small full">{add.error.message}</p>}
    </form>
  );
}

function BlockRows({ rows }: { rows: BlockEntry[] }) {
  const done = useInvalidate();
  const remove = useMutation({ mutationFn: (id: number) => data.unblock(id), onSuccess: done });
  if (!rows.length) return <p className="muted empty">Nothing blocked.</p>;
  return (
    <div className="table-wrap">
      <table className="stack">
        <thead>
          <tr>
            <th>IP or network</th>
            <th>Source</th>
            <th>Reason</th>
            <th>Added</th>
            <th>Expires</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {rows.map((b) => (
            <tr key={b.id} className={b.allowed ? "offline" : undefined}>
              <td className="mono">
                {b.network.includes("/") ? (
                  b.network
                ) : (
                  <a href={`#/ip/${encodeURIComponent(b.network)}`}>{b.network}</a>
                )}
                {b.allowed && (
                  <span className="tag quiet" title="Overlaps the allowlist, which wins: not published (or published without the allowed addresses).">
                    allowlist wins
                  </span>
                )}
              </td>
              <td>
                {b.source === "auto" && b.finding_id ? (
                  <a href={`#/threats/${b.finding_id}`} className="tag bad">
                    automatic
                  </a>
                ) : (
                  <span className={b.source === "auto" ? "tag bad" : "tag"}>{b.source === "auto" ? "automatic" : "manual"}</span>
                )}
              </td>
              <td className="small wrap-anywhere">{b.reason}</td>
              <td className="small" title={when(b.created_at)} data-label="added">
                {ago(b.created_at)}
              </td>
              <td className="small" title={when(b.expires_at)} data-label="expires">
                {b.expires_at ? new Date(b.expires_at).toLocaleDateString() : "never"}
              </td>
              <td>
                <button
                  type="button"
                  className="plain danger-text"
                  disabled={remove.isPending}
                  onClick={() => remove.mutate(b.id)}
                  title={b.source === "auto" ? "Stays off unless this IP scores again" : undefined}
                >
                  Remove
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {remove.error && <p className="error small">{remove.error.message}</p>}
    </div>
  );
}

function Allowlist() {
  const done = useInvalidate();
  const q = useQuery({ queryKey: ["allowlist"], queryFn: data.allowlist });
  const [network, setNetwork] = useState("");
  const [note, setNote] = useState("");
  const add = useMutation({
    mutationFn: () => data.allow({ network, note }),
    onSuccess: () => {
      setNetwork("");
      setNote("");
      done();
    },
  });
  const remove = useMutation({ mutationFn: (id: number) => data.unallow(id), onSuccess: done });
  return (
    <section className="card">
      <h2>Allowlist</h2>
      <p className="muted small">Never blocked and never scored, even inside a blocked range.</p>
      <form
        className="row rule-form"
        onSubmit={(e) => {
          e.preventDefault();
          add.mutate();
        }}
      >
        <input aria-label="IP or CIDR to allow" placeholder="IP or CIDR" value={network} onChange={(e) => setNetwork(e.target.value)} required />
        <input aria-label="Note" placeholder="Note (optional)" value={note} onChange={(e) => setNote(e.target.value)} />
        <button type="submit" disabled={!network.trim() || add.isPending}>
          Allow
        </button>
      </form>
      {(add.error ?? remove.error) && <p className="error small">{(add.error ?? remove.error)?.message}</p>}
      {q.data && (
        <ul className="timeline">
          {q.data.map((a) => (
            <li key={`${a.source}-${a.network}`} className="list-row">
              <span className="mono">{a.network}</span>
              <span className="muted small">{a.note || ALLOW_SOURCE[a.source]}</span>
              {a.id !== null ? (
                <button type="button" className="plain danger-text" onClick={() => remove.mutate(a.id!)} disabled={remove.isPending}>
                  Remove
                </button>
              ) : (
                <span className="tag quiet">from {ALLOW_SOURCE[a.source]}</span>
              )}
            </li>
          ))}
        </ul>
      )}
      {q.data && !q.data.length && <p className="muted">Empty.</p>}
    </section>
  );
}

export function Blocklist() {
  const q = useQuery({ queryKey: ["blocklist"], queryFn: data.blocklist });
  const d = q.data;
  const s = d?.sync;
  return (
    <div className="page">
      <section className="card">
        <div className="card-head">
          <h2>Blocklist</h2>
          {d && <span className="muted small">{d.published.toLocaleString()} published after the allowlist</span>}
        </div>
        <p className="muted small">
          Malicious IPs are added by themselves and drop off {d ? d.ttl_days : 30} days after they were last seen. Entries
          you add stay until they expire or you remove them.
        </p>
        <AddBlock />
        {q.error && <p className="error">{q.error.message}</p>}
        {d && <BlockRows rows={d.entries} />}
      </section>

      <div className="grid">
        <section className="card">
          <h2>Feed</h2>
          {d?.feed_enabled ? (
            <>
              <p className="small">One IP or CIDR per line, for a firewall or another tool to pull:</p>
              <p className="mono small wrap-anywhere notice">{window.location.origin}/feed/blocklist.txt?token=…</p>
              <p className="muted small">Use your TCOP_FEED_TOKEN, or send it as an Authorization: Bearer header.</p>
            </>
          ) : (
            <p className="muted small">Off. Set TCOP_FEED_TOKEN to publish the list at /feed/blocklist.txt.</p>
          )}
        </section>
        <section className="card">
          <div className="card-head">
            <h2>Cloudflare list</h2>
            {s?.enabled && s.at && <span className={s.ok ? (s.dropped ? "pill warn" : "pill ok") : "pill bad"}>{s.ok ? "in sync" : "failing"}</span>}
          </div>
          {!s?.enabled ? (
            <p className="muted small">
              Off. Set TCOP_CF_BLOCK_LIST_ID to keep a Cloudflare IP list in step, and block it with a WAF rule (see
              docs/blocklist.md).
            </p>
          ) : !s.at ? (
            <p className="muted small">Not synced yet: it runs after each detection pass.</p>
          ) : s.ok ? (
            <p className="small">
              {s.list_name ?? "The list"} holds {s.items?.toLocaleString()} entries. Last sync {ago(s.at)}: +{s.added} −{s.removed}.
              {!!s.dropped && ` ${s.dropped.toLocaleString()} left out to stay under TCOP_CF_BLOCK_LIST_MAX.`}
            </p>
          ) : (
            <p className="error small">
              {ago(s.at)}: {s.error}
            </p>
          )}
        </section>
      </div>

      <Allowlist />
    </div>
  );
}
