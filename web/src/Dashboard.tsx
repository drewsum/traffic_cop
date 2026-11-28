import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { data, type Bucket, type Range, type Share } from "./api";
import { Masthead } from "./Masthead";
import { Events } from "./Exposure";
import { FindingLine, IpLink, RangePicker, Verdict, formatBytes, setQuery, useRoute } from "./util";

function useWidth<T extends HTMLElement>() {
  const ref = useRef<T>(null);
  const [width, setWidth] = useState(600);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    setWidth(el.clientWidth);
    const obs = new ResizeObserver(([e]) => setWidth(e.contentRect.width));
    obs.observe(el);
    return () => obs.disconnect();
  }, []);
  return [ref, width] as const;
}

function label(t: string, range: Range) {
  const d = new Date(t);
  if (range === "24h") return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  if (range === "7d") return d.toLocaleString([], { weekday: "short", hour: "2-digit" });
  return d.toLocaleDateString([], { month: "short", day: "numeric" });
}

/** The top of the y axis: four gridline steps of a round size (1, 2, 2.5 or 5 x 10^n). */
function niceMax(v: number) {
  if (v <= 4) return 4;
  const raw = v / 4;
  const p = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 2.5, 5, 10].find((s) => s * p >= raw) ?? 10;
  return step * p * 4;
}

/** Requests per bucket: one series, bars from the baseline, a tooltip per bar. */
function RequestsChart({ series, range }: { series: Bucket[]; range: Range }) {
  const [ref, width] = useWidth<HTMLDivElement>();
  const [hover, setHover] = useState<number | null>(null);
  const height = 180;
  const left = 44;
  const bottom = 22;
  const plotW = Math.max(10, width - left);
  const plotH = height - bottom - 6;
  const max = niceMax(Math.max(...series.map((b) => b.requests), 0));
  const slot = plotW / Math.max(1, series.length);
  const barW = Math.max(1, Math.min(28, slot - 2));
  const y = (v: number) => 6 + plotH - (v / max) * plotH;
  const every = Math.ceil(series.length / Math.max(1, Math.floor(plotW / 70)));
  const h = hover !== null ? series[hover] : null;
  return (
    <div className="chart" ref={ref} onMouseLeave={() => setHover(null)}>
      <svg height={height} role="img" aria-label="Requests over time">
        {[0, 0.25, 0.5, 0.75, 1].map((f) => (
          <g key={f}>
            <line className="grid-line" x1={left} x2={width} y1={y(max * f)} y2={y(max * f)} />
            <text className="axis" x={left - 6} y={y(max * f) + 4} textAnchor="end">
              {Math.round(max * f).toLocaleString()}
            </text>
          </g>
        ))}
        {series.map((b, i) => (
          <rect
            key={b.t}
            className={hover === i ? "hit on" : "hit"}
            x={left + i * slot}
            y={6}
            width={slot}
            height={plotH}
            onMouseEnter={() => setHover(i)}
          />
        ))}
        <g className="bars">
          {series.map((b, i) => {
            const top = y(b.requests);
            const hgt = 6 + plotH - top;
            if (b.requests <= 0) return null;
            const r = Math.min(4, barW / 2, hgt);
            const x = left + i * slot + (slot - barW) / 2;
            const base = 6 + plotH;
            // Rounded top, square at the baseline.
            const d = `M${x},${base} V${top + r} Q${x},${top} ${x + r},${top} H${x + barW - r} Q${x + barW},${top} ${x + barW},${top + r} V${base} Z`;
            return <path key={b.t} className="allowed" d={d} />;
          })}
        </g>
        {series.map((b, i) =>
          i % every === 0 ? (
            <text key={b.t} className="axis" x={left + i * slot + slot / 2} y={height - 6} textAnchor="middle">
              {label(b.t, range)}
            </text>
          ) : null,
        )}
      </svg>
      {h && hover !== null && (
        <div
          className="tooltip"
          style={{ left: Math.min(Math.max(0, left + hover * slot + slot / 2 - 80), width - 170), top: 0 }}
        >
          <strong>{new Date(h.t).toLocaleString()}</strong>
          <div>{h.requests.toLocaleString()} requests</div>
          <div className="muted">{formatBytes(h.bytes_out)} served</div>
          {h.cf_actions > 0 && <div className="muted">{h.cf_actions.toLocaleString()} Cloudflare actions</div>}
        </div>
      )}
    </div>
  );
}

function Shares({ rows, link }: { rows: Share[]; link: (name: string) => string }) {
  if (!rows.length) return <p className="muted">No traffic in this range.</p>;
  const max = rows[0].requests || 1;
  return (
    <ul className="shares">
      {rows.map((r) => (
        <li key={r.name}>
          <a className="name mono" href={link(r.name)} title={r.name}>
            {r.name}
          </a>
          <span className="value">{r.requests.toLocaleString()}</span>
          <span className="bar" style={{ width: `${(r.requests / max) * 100}%` }} />
        </li>
      ))}
    </ul>
  );
}

const RANGE_HOURS: Record<Range, number> = { "24h": 24, "7d": 168, "30d": 720 };

export function Dashboard() {
  const route = useRoute();
  const initial = route.query.get("range");
  const [range, setRange] = useState<Range>(initial === "7d" || initial === "30d" ? initial : "24h");
  const q = useQuery({ queryKey: ["dashboard", range], queryFn: () => data.dashboard(range) });
  const d = q.data;
  const traffic = (extra: string) => `#/traffic?hours=${RANGE_HOURS[range]}&${extra}`;

  return (
    <div className="page">
      <Masthead />
      <div className="range-bar">
        <RangePicker
          value={range}
          onChange={(r) => {
            setRange(r);
            setQuery("/", { range: r === "24h" ? "" : r });
          }}
        />
        {d && <span className="muted small">Cloudflare's sampled estimates</span>}
      </div>
      {q.error && <p className="error">{q.error.message}</p>}
      {d && (
        <>
          <div className="tiles">
            <a className="tile" href={`#/traffic?hours=${RANGE_HOURS[range]}`}>
              <span className="tile-label">Requests</span>
              <span className="tile-value">{d.requests.toLocaleString()}</span>
              <span className="tile-sub">{formatBytes(d.bytes_out)} served</span>
            </a>
            <div className="tile">
              <span className="tile-label">Visitors</span>
              <span className="tile-value">{d.ips.toLocaleString()}</span>
              <span className="tile-sub">distinct IPs</span>
            </div>
            <a className="tile" href="#/threats?status=open">
              <span className="tile-label">Open findings</span>
              <span className={`tile-value ${d.open_malicious ? "bad" : d.open_suspicious ? "warn" : "ok"}`}>
                {(d.open_malicious + d.open_suspicious).toLocaleString()}
              </span>
              <span className="tile-sub">
                {d.open_malicious} malicious, {d.open_suspicious} suspicious
              </span>
            </a>
            <div className="tile">
              <span className="tile-label">Cloudflare actions</span>
              <span className="tile-value">{d.cf_actions.toLocaleString()}</span>
              <span className="tile-sub">blocked, challenged or logged</span>
            </div>
          </div>

          <section className="card">
            <h2>Requests</h2>
            <RequestsChart series={d.series} range={range} />
          </section>

          <div className="grid">
            <section className="card">
              <h2>Top countries</h2>
              <Shares rows={d.countries} link={(c) => traffic(`country=${encodeURIComponent(c)}`)} />
            </section>
            <section className="card">
              <h2>Top IPs</h2>
              {d.top_ips.length ? (
                <ul className="shares">
                  {d.top_ips.map((r) => (
                    <li key={r.ip}>
                      <span className="name">
                        <IpLink ip={r.ip} /> <span className="muted small">{r.country}</span>
                        {r.verdict && <Verdict verdict={r.verdict} />}
                      </span>
                      <span className="value">{r.requests.toLocaleString()}</span>
                      <span className="bar" style={{ width: `${(r.requests / (d.top_ips[0].requests || 1)) * 100}%` }} />
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="muted">No traffic in this range.</p>
              )}
            </section>
            <section className="card">
              <h2>Top hostnames</h2>
              <Shares rows={d.hosts} link={(h) => traffic(`host=${encodeURIComponent(h)}`)} />
            </section>
          </div>

          <div className="grid">
            <section className="card">
              <div className="card-head">
                <h2>Open findings</h2>
                <a href="#/threats?status=open" className="small">
                  All findings
                </a>
              </div>
              {d.findings.length ? (
                <ul className="timeline">
                  {d.findings.map((f) => (
                    <FindingLine key={f.id} f={f} />
                  ))}
                </ul>
              ) : (
                <p className="muted">Nothing open. All clear.</p>
              )}
            </section>
            <section className="card">
              <div className="card-head">
                <h2>Exposure changes</h2>
                <a href="#/exposure" className="small">
                  Exposure
                </a>
              </div>
              <Events rows={d.events} />
            </section>
          </div>
        </>
      )}
    </div>
  );
}
