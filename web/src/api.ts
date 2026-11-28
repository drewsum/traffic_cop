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
