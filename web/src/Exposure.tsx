import { useQuery } from "@tanstack/react-query";
import {
  api,
  type ConnectorRow,
  type ExposureEvent,
  type HostnameRow,
  type LanPortRow,
} from "./api";
import { ago, when } from "./util";

const SEVERITY_CLASS: Record<string, string> = {
  critical: "tag bad",
  warning: "tag warn",
  info: "tag quiet",
};

function HostState({ h }: { h: HostnameRow }) {
  if (!h.in_ingress) return <span className="tag warn">stale DNS</span>;
  if (!h.in_dns) return <span className="tag quiet">no DNS</span>;
  if (h.dns_mismatch)
    return <span className="tag warn">DNS → other tunnel</span>;
  return <span className="tag">exposed</span>;
}

const ACCESS: Record<string, [string, string, string]> = {
  login: [
    "tag ok-tag",
    "Access login",
    "Cloudflare Access asks for a login first",
  ],
  everyone: [
    "tag warn",
    "Access: anyone",
    "An Allow policy for everyone: any email address can log in with a one-time PIN",
  ],
  partial: [
    "tag quiet",
    "Access on a path",
    "Only some paths are behind an Access application",
  ],
  bypass: [
    "tag quiet",
    "Access bypass",
    "A Bypass policy lets everyone through: public",
  ],
  public: [
    "tag quiet",
    "public",
    "No Access application covers it: anyone can reach it",
  ],
};

function AccessState({ h }: { h: HostnameRow }) {
  if (!h.in_ingress) return null;
  const open = h.admin_ui && h.access && h.access !== "login";
  const [cls, label, title] = h.access ? ACCESS[h.access] : ["", "", ""];
  return (
    <>
      {h.access && (
        <span
          className={cls}
          title={h.access_app ? `${title} (${h.access_app})` : title}
        >
          {label}
        </span>
      )}
      {h.admin_ui && (
        <div className="small">
          <span
            className={open ? "tag bad" : "tag quiet"}
            title={
              open
                ? "An admin UI anyone on the internet can reach: put it behind Cloudflare Access"
                : "An admin UI"
            }
          >
            {h.admin_ui}
          </span>
        </div>
      )}
    </>
  );
}

function Hostnames({ rows }: { rows: HostnameRow[] }) {
  if (!rows.length) return <p className="muted">No hostnames yet.</p>;
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Hostname</th>
            <th>State</th>
            <th>Access</th>
            <th>Service</th>
            <th>Container</th>
            <th>Tunnel</th>
            <th>Last request</th>
            <th>24 h</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((h) => (
            <tr key={h.hostname + h.path}>
              <td className="mono">
                {h.hostname}
                {h.path}
              </td>
              <td>
                <HostState h={h} />
              </td>
              <td>
                <AccessState h={h} />
              </td>
              <td className="mono">{h.service ?? ""}</td>
              <td title={h.container_image ?? undefined}>
                {h.container_name ??
                  (h.in_ingress ? (
                    <span className="muted">none found</span>
                  ) : (
                    ""
                  ))}
                {h.container_status && (
                  <div className="small muted">{h.container_status}</div>
                )}
              </td>
              <td>{h.tunnel ?? ""}</td>
              <td title={when(h.last_request)}>
                {h.last_request ? ago(h.last_request) : "never"}
              </td>
              <td>{h.requests_24h.toLocaleString()}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Connectors({
  rows,
  checked,
}: {
  rows: ConnectorRow[];
  checked: string | null;
}) {
  return (
    <section className="card">
      <div className="card-head">
        <h2>cloudflared</h2>
        {checked && <span className="small muted">checked {ago(checked)}</span>}
      </div>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Connector</th>
              <th>State</th>
              <th>Edge</th>
              <th>Requests/min</th>
              <th>Errors/min</th>
              <th>RTT</th>
              <th>Version</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((c) => (
              <tr key={c.name}>
                <td className="mono">{c.name}</td>
                <td>
                  {c.up ? (
                    <span className="tag ok-tag">
                      {c.connections} connections
                    </span>
                  ) : (
                    <span className="tag bad" title={c.error ?? undefined}>
                      {c.error ?? "no connections"}
                    </span>
                  )}
                </td>
                <td className="mono small">{c.locations.join(", ")}</td>
                <td>{c.req_per_min ?? ""}</td>
                <td className={c.err_per_min ? "bad-text" : undefined}>
                  {c.err_per_min ?? ""}
                </td>
                <td>{c.rtt_ms != null ? `${c.rtt_ms} ms` : ""}</td>
                <td className="small muted">{c.version ?? ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function LanPorts({ rows }: { rows: LanPortRow[] }) {
  const open = rows.filter((p) => p.open);
  // The column only means something once the LAN sensor has reported a connection.
  const sensor = rows.some((p) => p.last_connection);
  if (!open.length) {
    return (
      <p className="muted">
        No open ports known. Set TCOP_NAS_HOST to scan the NAS.
      </p>
    );
  }
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Port</th>
            <th>Reach</th>
            <th>Container</th>
            <th>Seen by</th>
            <th>Since</th>
            {sensor && <th>Last LAN connection</th>}
          </tr>
        </thead>
        <tbody>
          {open.map((p) => (
            <tr key={`${p.port}/${p.proto}`}>
              <td className="mono">
                {p.port}/{p.proto}
              </td>
              <td>
                {p.tunneled_by.length ? (
                  <span className="tag" title={p.tunneled_by.join(", ")}>
                    tunneled
                  </span>
                ) : (
                  <span className="tag quiet">LAN only</span>
                )}
              </td>
              <td title={p.container_image ?? undefined}>
                {p.container_name ?? ""}
              </td>
              <td className="small">
                {[p.via_docker && "Docker", p.via_scan && "scan"]
                  .filter(Boolean)
                  .join(", ")}
              </td>
              <td title={when(p.first_seen)}>{ago(p.first_seen)}</td>
              {sensor && (
                <td title={when(p.last_connection)}>
                  {p.last_connection ? ago(p.last_connection) : <span className="muted">none seen</span>}
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function Events({ rows }: { rows: ExposureEvent[] }) {
  if (!rows.length) return <p className="muted">No changes recorded yet.</p>;
  return (
    <ul className="timeline">
      {rows.map((e, i) => (
        <li key={i}>
          <time title={when(e.at)}>{ago(e.at)}</time>{" "}
          <span className={SEVERITY_CLASS[e.severity]}>{e.severity}</span>{" "}
          {e.message}
        </li>
      ))}
    </ul>
  );
}

export function Exposure() {
  const q = useQuery({
    queryKey: ["exposure"],
    queryFn: api.exposure,
    refetchInterval: 60_000,
  });
  if (q.error) return <p className="error">{q.error.message}</p>;
  if (!q.data) return <p className="muted">Loading…</p>;
  const {
    tunnels,
    connectors,
    connectors_checked_at,
    hostnames,
    lan_ports,
    wan,
    events,
  } = q.data;
  const active = tunnels.filter((t) => t.active);
  const down = active.filter(
    (t) => t.status !== "healthy" && t.status !== "degraded",
  );

  return (
    <div className="page">
      <section className="card">
        <div className="card-head">
          <h2>Hostnames</h2>
          <span className={down.length ? "pill bad" : "pill ok"}>
            {down.length
              ? `${down.length} of ${active.length} tunnels down`
              : `${active.length} tunnels connected`}
          </span>
        </div>
        <Hostnames rows={hostnames} />
      </section>

      {connectors.length > 0 && (
        <Connectors rows={connectors} checked={connectors_checked_at} />
      )}

      <section className="card">
        <div className="card-head">
          <h2>WAN</h2>
          {wan.checked_at && (
            <span className={wan.open_ports.length ? "pill bad" : "pill ok"}>
              {wan.open_ports.length
                ? `open: ${wan.open_ports.join(", ")}`
                : "nothing open"}
            </span>
          )}
        </div>
        {wan.checked_at ? (
          <p className="small muted">
            What Shodan InternetDB has seen on {wan.ip}, checked{" "}
            {ago(wan.checked_at)}. Nothing should be open: every service comes
            in through a tunnel.
            {wan.vulns.length > 0 && ` Known CVEs: ${wan.vulns.join(", ")}.`}
          </p>
        ) : (
          <p className="muted">Not checked yet (or TCOP_WAN_CHECK is off).</p>
        )}
      </section>

      <section className="card">
        <h2>LAN ports</h2>
        <LanPorts rows={lan_ports} />
      </section>

      <section className="card">
        <h2>Changes</h2>
        <Events rows={events} />
      </section>
    </div>
  );
}
