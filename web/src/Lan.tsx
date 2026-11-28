import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { data, type LanRange } from "./api";
import { IpLink, RangePicker, Verdict, ago, formatBytes, when } from "./util";

const RANGES: LanRange[] = ["1h", "24h", "7d", "30d"];

function Bytes({ n }: { n: number | null }) {
  return n == null ? <span className="muted">–</span> : <>{formatBytes(n)}</>;
}

/** The Traffic page's LAN tab: connections to the NAS from the conntrack sensor. */
export function LanTraffic() {
  const [range, setRange] = useState<LanRange>("24h");
  const q = useQuery({ queryKey: ["lan", range], queryFn: () => data.lan(range), refetchInterval: 60_000 });
  const d = q.data;

  if (d && !d.sensor.enabled) {
    return (
      <section className="card">
        <h2>LAN traffic</h2>
        <p>
          The LAN sensor is off. It's an optional, separate stack that reads the NAS's connection tracking to show which LAN
          devices use which NAS ports, and checks the NAS's own outbound connections against the threat feeds. Set{" "}
          <code>TCOP_SENSOR_TOKEN</code> and deploy <code>deploy/portainer-sensor-compose.yml</code> (docs/lan-traffic.md).
        </p>
      </section>
    );
  }

  const exportHref = (direction: string) => `/api/lan/export?range=${range}&direction=${direction}`;
  return (
    <>
      <div className="range-bar">
        <RangePicker value={range} onChange={setRange} options={RANGES} />
        {d && (
          <span className="muted small">
            {d.sensor.last_report ? `Sensor reported ${ago(d.sensor.last_report)}` : "Waiting for the sensor's first report"}
            {d.sensor.accounting === false && " · byte counts off (nf_conntrack_acct=0)"}
          </span>
        )}
        <span className="links small">
          <a href={exportHref("in")} download>
            Export CSV
          </a>
          <a href={exportHref("out")} download>
            Outbound CSV
          </a>
        </span>
      </div>
      {q.error && <p className="error">{q.error.message}</p>}
      {d && (
        <>
          <section className="card">
            <h2>By NAS port</h2>
            {d.ports.length ? (
              <div className="table-wrap">
                <table className="stack">
                  <thead>
                    <tr>
                      <th>Port</th>
                      <th>Service</th>
                      <th>Connections</th>
                      <th>Bytes</th>
                      <th>Clients</th>
                      <th>Last</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.ports.map((p) => (
                      <tr key={`${p.proto}/${p.port}`}>
                        <td className="mono">
                          {p.port}/{p.proto}
                        </td>
                        <td data-label="service">{p.container_name ?? <span className="muted">–</span>}</td>
                        <td data-label="connections">{p.connections.toLocaleString()}</td>
                        <td data-label="bytes">
                          <Bytes n={p.bytes} />
                        </td>
                        <td data-label="clients">{p.clients.toLocaleString()}</td>
                        <td data-label="last" title={when(p.last_seen)}>
                          {ago(p.last_seen)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="muted empty">No LAN connections in this range.</p>
            )}
          </section>

          <section className="card">
            <h2>By client</h2>
            {d.clients.length ? (
              <div className="table-wrap">
                <table className="stack">
                  <thead>
                    <tr>
                      <th>Client</th>
                      <th>Connections</th>
                      <th>Bytes</th>
                      <th>Ports</th>
                      <th>First seen</th>
                      <th>Last</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.clients.map((c) => (
                      <tr key={c.ip}>
                        <td className="nowrap">
                          <span className="mono">{c.ip}</span> {c.name && <span className="muted small">{c.name}</span>}
                          {c.verdict && <Verdict verdict={c.verdict} />}
                        </td>
                        <td data-label="connections">{c.connections.toLocaleString()}</td>
                        <td data-label="bytes">
                          <Bytes n={c.bytes} />
                        </td>
                        <td data-label="ports" className="mono small wrap-anywhere">
                          {c.ports.join(", ")}
                        </td>
                        <td data-label="first seen" title={when(c.first_seen)}>
                          {c.first_seen ? ago(c.first_seen) : "–"}
                        </td>
                        <td data-label="last" title={when(c.last_seen)}>
                          {ago(c.last_seen)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="muted empty">No LAN clients in this range.</p>
            )}
          </section>

          <section className="card">
            <h2>Outbound from the NAS</h2>
            {d.outbound.length ? (
              <div className="table-wrap">
                <table className="stack">
                  <thead>
                    <tr>
                      <th>Remote</th>
                      <th>Port</th>
                      <th>Connections</th>
                      <th>Bytes</th>
                      <th>Threat feeds</th>
                      <th>Last</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.outbound.slice(0, 50).map((o) => (
                      <tr key={`${o.ip}-${o.proto}/${o.port}`}>
                        <td className="nowrap">
                          <IpLink ip={o.ip} />
                          {o.verdict && <Verdict verdict={o.verdict} />}
                        </td>
                        <td data-label="port" className="mono">
                          {o.port}/{o.proto}
                        </td>
                        <td data-label="connections">{o.connections.toLocaleString()}</td>
                        <td data-label="bytes">
                          <Bytes n={o.bytes} />
                        </td>
                        <td data-label="feeds">
                          {o.feeds.length ? (
                            o.feeds.map((f) => (
                              <span key={f} className="tag bad">
                                {f}
                              </span>
                            ))
                          ) : (
                            <span className="muted">none</span>
                          )}
                        </td>
                        <td data-label="last" title={when(o.last_seen)}>
                          {ago(o.last_seen)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="muted empty">No outbound connections recorded (or the sensor's outbound check is off).</p>
            )}
            {d.outbound.length > 50 && (
              <p className="muted small">
                The 50 busiest of {d.outbound.length.toLocaleString()}, flagged first; the CSV has them all.
              </p>
            )}
          </section>
        </>
      )}
      <p className="muted small">
        From the kernel's connection tracking on the NAS: one connection per TCP connection or UDP flow. Bytes need
        nf_conntrack_acct and are counted when a connection ends.
      </p>
    </>
  );
}
