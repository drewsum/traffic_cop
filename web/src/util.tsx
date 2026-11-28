import { useEffect, useState } from "react";

export function formatBytes(n: number): string {
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i++;
  }
  return `${n.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

export function when(iso: string | null | undefined): string {
  return iso ? new Date(iso).toLocaleString() : "";
}

export function ago(iso: string | null): string {
  if (!iso) return "never";
  const minutes = (Date.now() - new Date(iso).getTime()) / 60_000;
  if (minutes < 2) return "just now";
  if (minutes < 120) return `${Math.round(minutes)} min ago`;
  if (minutes < 2880) return `${Math.round(minutes / 60)} h ago`;
  return `${Math.round(minutes / 1440)} days ago`;
}

/** The location hash as a path and its query: "#/files?q=x" -> ["/files", {q: "x"}]. */
export interface Route {
  path: string;
  parts: string[];
  query: URLSearchParams;
}

function parse(hash: string): Route {
  const raw = hash.replace(/^#/, "") || "/";
  const [path, qs = ""] = raw.split("?", 2);
  return { path, parts: path.split("/").filter(Boolean), query: new URLSearchParams(qs) };
}

export function useRoute(): Route {
  const [hash, setHash] = useState(window.location.hash);
  useEffect(() => {
    const onChange = () => {
      setHash(window.location.hash);
      window.scrollTo(0, 0);
    };
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);
  return parse(hash);
}

/** Update the hash's query without adding a history entry per keystroke. */
export function setQuery(path: string, params: Record<string, string>) {
  const qs = new URLSearchParams(Object.entries(params).filter(([, v]) => v)).toString();
  window.history.replaceState(null, "", `#${path}${qs ? `?${qs}` : ""}`);
}

export const VERDICT_CLASS: Record<string, string> = {
  malicious: "pill bad",
  suspicious: "pill warn",
};

export function Verdict({ verdict }: { verdict: string }) {
  return <span className={verdict === "malicious" ? "tag bad" : "tag warn"}>{verdict}</span>;
}

export function IpLink({ ip }: { ip: string }) {
  return (
    <a className="mono" href={`#/ip/${encodeURIComponent(ip)}`}>
      {ip}
    </a>
  );
}

export function RangePicker<T extends string>({
  value,
  onChange,
  options = ["24h", "7d", "30d"] as T[],
}: {
  value: T;
  onChange: (v: T) => void;
  options?: T[];
}) {
  return (
    <div className="segmented" role="group" aria-label="Time range">
      {options.map((o) => (
        <button key={o} type="button" className={o === value ? "on" : undefined} aria-pressed={o === value} onClick={() => onChange(o)}>
          {o}
        </button>
      ))}
    </div>
  );
}

export function FindingLine({ f }: { f: { id: number; subject: string; verdict: string; summary: string; last_seen: string; kind: string } }) {
  return (
    <li>
      <time title={when(f.last_seen)}>{ago(f.last_seen)}</time>
      <a href={`#/threats/${f.id}`} className="mono">
        {f.subject}
      </a>
      <Verdict verdict={f.verdict} /> <span className="muted small">{f.summary}</span>
    </li>
  );
}

export function statusClass(status: number) {
  return status >= 500 ? "st5" : status >= 400 ? "st4" : status >= 300 ? "st3" : "st2";
}
