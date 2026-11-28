export interface Health {
  status: string;
  version: string;
  commit: string;
  database: boolean;
}

export interface Session {
  auth_enabled: boolean;
  authenticated: boolean;
}

export interface TunnelRow {
  id: string;
  name: string;
  status: string;
  connections: number;
  config_src: string;
  first_seen: string;
  last_seen: string;
  active: boolean;
}

export interface ConnectorRow {
  name: string;
  up: boolean;
  error: string | null;
  connections: number;
  req_per_min: number | null;
  err_per_min: number | null;
  concurrent: number;
  rtt_ms: number | null;
  version: string | null;
  locations: string[];
}

export interface HostnameRow {
  hostname: string;
  path: string;
  tunnel: string | null;
  service: string | null;
  in_ingress: boolean;
  in_dns: boolean;
  dns_mismatch: boolean;
  container_name: string | null;
  container_image: string | null;
  container_status: string | null;
  access: "public" | "bypass" | "partial" | "everyone" | "login" | null;
  access_app: string | null;
  admin_ui: string | null;
  first_seen: string;
  last_request: string | null;
  requests_24h: number;
}

export interface LanPortRow {
  port: number;
  proto: string;
  open: boolean;
  via_docker: boolean;
  via_scan: boolean;
  container_name: string | null;
  container_image: string | null;
  tunneled_by: string[];
  first_seen: string;
  last_seen: string;
  last_connection: string | null;
}

export interface ExposureEvent {
  at: string;
  kind: string;
  severity: string;
  subject: string;
  message: string;
}

export interface Exposure {
  tunnels: TunnelRow[];
  connectors: ConnectorRow[];
  connectors_checked_at: string | null;
  hostnames: HostnameRow[];
  lan_ports: LanPortRow[];
  wan: { ip: string | null; checked_at: string | null; open_ports: number[]; vulns: string[] };
  events: ExposureEvent[];
}

/** Fired when the API answers 401, so the app can show the login page. */
export const UNAUTHORIZED_EVENT = "tcop:unauthorized";

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch(path, {
    method,
    headers: body === undefined ? undefined : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 401 && !path.startsWith("/api/auth/")) {
    window.dispatchEvent(new Event(UNAUTHORIZED_EVENT));
  }
  if (!res.ok) {
    const detail = await res
      .json()
      .then((j: { detail?: unknown }) => (typeof j.detail === "string" ? j.detail : ""))
      .catch(() => "");
    throw new Error(detail || `${method} ${path}: ${res.status}`);
  }
  if (res.status === 204) return undefined as T;
  return res.json() as Promise<T>;
}

const get = <T>(path: string) => request<T>("GET", path);

export const api = {
  health: () => get<Health>("/api/health"),
  session: () => get<Session>("/api/auth/session"),
  login: (password: string) => request<Session>("POST", "/api/auth/login", { password }),
  logout: () => request<Session>("POST", "/api/auth/logout"),
  exposure: () => get<Exposure>("/api/exposure"),
};

export interface FindingRow {
  id: number;
  kind: "ip" | "host" | "lan" | "lan_port" | "outbound";
  subject: string;
  status: "open" | "acknowledged";
  verdict: "suspicious" | "malicious";
  score: number;
  summary: string;
  rules: string[];
  opened_at: string;
  acked_at: string | null;
  alerted_at: string | null;
  first_seen: string;
  last_seen: string;
  reopened: number;
}

export interface RequestRow {
  minute: string;
  ip: string;
  country: string | null;
  host: string;
  method: string;
  path: string;
  status: number;
  ua: string;
  count: number;
}

export interface RuleEvidence {
  rule: string;
  points: number;
  summary: string;
  details: Record<string, unknown> | null;
}

export interface FindingDetail extends FindingRow {
  evidence: {
    rules?: RuleEvidence[];
    window?: { since: string; until: string };
    requests?: number;
    hosts?: unknown[];
    countries?: string[];
    connections?: number; // LAN findings
    ports?: number[];
    name?: string | null;
  };
  requests: RequestRow[];
}

export interface Bucket {
  t: string;
  requests: number;
  bytes_out: number;
  cf_actions: number;
}

export interface Share {
  name: string;
  requests: number;
}

export type Range = "24h" | "7d" | "30d";

export interface Dashboard {
  range: Range;
  bucket_seconds: number;
  series: Bucket[];
  requests: number;
  bytes_out: number;
  ips: number;
  cf_actions: number;
  countries: Share[];
  top_ips: { ip: string; country: string | null; requests: number; verdict: string | null }[];
  hosts: Share[];
  open_malicious: number;
  open_suspicious: number;
  findings: FindingRow[];
  events: ExposureEvent[];
}

export interface Live {
  level: "clear" | "suspicious" | "malicious";
  open_malicious: number;
  open_suspicious: number;
  requests_24h: number;
  recent: {
    minute: string;
    ip: string;
    country: string | null;
    method: string;
    host: string;
    path: string;
    status: number;
  }[];
}

export interface TrafficRow {
  minute: string;
  ip: string;
  country: string | null;
  asn: number | null;
  asn_org: string | null;
  host: string;
  method: string;
  path: string;
  status: number;
  ua: string;
  count: number;
  bytes_out: number;
  verdict: string | null;
}

export interface TrafficPage {
  total: number;
  requests: number;
  items: TrafficRow[];
}

export interface IpInfo {
  ip: string;
  country: string | null;
  asn: number | null;
  asn_org: string | null;
  feeds: string[];
  tor: boolean;
  abuse: {
    score: number;
    reports: number;
    users: number;
    last_reported: string | null;
    usage: string | null;
    isp: string | null;
    domain: string | null;
    is_tor: boolean | null;
    checked_at: string;
  } | null;
  requests: number;
  first_seen: string | null;
  last_seen: string | null;
  hosts: { host: string; requests: number }[];
  security_events: number;
}

export interface BlockEntry {
  id: number;
  network: string;
  source: "auto" | "manual";
  reason: string;
  finding_id: number | null;
  created_at: string;
  updated_at: string;
  expires_at: string | null;
  allowed: boolean;
}

export interface Blocklist {
  entries: BlockEntry[];
  published: number;
  ttl_days: number;
  feed_enabled: boolean;
  sync: {
    enabled: boolean;
    at: string | null;
    ok: boolean | null;
    error: string | null;
    list_name: string | null;
    items: number | null;
    added: number | null;
    removed: number | null;
    dropped: number | null;
  };
}

export interface AllowEntry {
  id: number | null;
  network: string;
  source: "list" | "settings" | "wan";
  note: string;
}

export interface Check {
  name: string;
  status: string;
  message: string;
  details: Record<string, unknown> | null;
  checked_at: string;
  problem_since: string | null;
}

export interface Intel {
  feeds: {
    name: string;
    kind: string;
    entries: number;
    attempted_at: string;
    ok_at: string | null;
    error: string | null;
  }[];
  abuseipdb: { enabled: boolean; used_today: number; daily_limit: number; paused_until: string | null };
  ips_known: number;
}

export interface Cursor {
  zone_id: string;
  dataset: string;
  synced_until: string;
  updated_at: string;
}

/** Drop empty values: the API's filters treat a missing parameter as "any". */
export function qs(params: Record<string, string | number | undefined | null>): string {
  const entries = Object.entries(params).filter(([, v]) => v !== undefined && v !== null && v !== "");
  return new URLSearchParams(entries.map(([k, v]) => [k, String(v)])).toString();
}

export type LanRange = "1h" | "24h" | "7d" | "30d";

export interface LanSummary {
  range: LanRange;
  sensor: { enabled: boolean; last_report: string | null; accounting: boolean | null; nas_addresses: string[] };
  ports: {
    port: number;
    proto: string;
    connections: number;
    bytes: number | null;
    clients: number;
    last_seen: string;
    container_name: string | null;
  }[];
  clients: {
    ip: string;
    name: string | null;
    connections: number;
    bytes: number | null;
    ports: number[];
    first_seen: string | null;
    last_seen: string;
    verdict: string | null;
  }[];
  outbound: {
    ip: string;
    port: number;
    proto: string;
    connections: number;
    bytes: number | null;
    last_seen: string;
    feeds: string[];
    verdict: string | null;
  }[];
}

export const data = {
  lan: (range: LanRange) => get<LanSummary>(`/api/lan/summary?range=${range}`),
  dashboard: (range: Range) => get<Dashboard>(`/api/dashboard?range=${range}`),
  live: () => get<Live>("/api/live"),
  traffic: (filter: string) => get<TrafficPage>(`/api/traffic?${filter}`),
  ip: (ip: string) => get<IpInfo>(`/api/ip/${encodeURIComponent(ip)}`),
  findings: (filter: string) => get<{ total: number; items: FindingRow[] }>(`/api/findings?${filter}`),
  finding: (id: number) => get<FindingDetail>(`/api/findings/${id}`),
  ack: (id: number) => request<FindingRow>("POST", `/api/findings/${id}/ack`),
  blocklist: () => get<Blocklist>("/api/blocklist"),
  block: (body: { network: string; reason?: string; expires_days?: number | null }) =>
    request<BlockEntry>("POST", "/api/blocklist", body),
  unblock: (id: number) => request<void>("DELETE", `/api/blocklist/${id}`),
  allowlist: () => get<AllowEntry[]>("/api/allowlist"),
  allow: (body: { network: string; note?: string }) => request<AllowEntry>("POST", "/api/allowlist", body),
  unallow: (id: number) => request<void>("DELETE", `/api/allowlist/${id}`),
  status: () => get<Check[]>("/api/status"),
  intel: () => get<Intel>("/api/intel"),
  cursors: () => get<Cursor[]>("/api/status/cursors"),
};

export interface NotificationRow {
  id: number;
  kind: string;
  title: string;
  body: string;
  ok: boolean;
  error: string | null;
  created_at: string;
}

export interface NotifyStatus {
  configured: boolean;
  services: number;
  links: boolean;
  min_verdict: string;
  exposure: string;
  max_per_hour: number;
  digest: boolean;
  digest_hour: number;
  digest_last: string | null;
  recent: NotificationRow[];
}

export const notifyApi = {
  status: () => get<NotifyStatus>("/api/notify"),
  test: () => request<{ ok: boolean; error: string | null }>("POST", "/api/notify/test"),
};
