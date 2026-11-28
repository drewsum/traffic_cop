import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect } from "react";
import { api, UNAUTHORIZED_EVENT } from "./api";
import { Blocklist } from "./Blocklist";
import { Dashboard } from "./Dashboard";
import { Exposure } from "./Exposure";
import { Login } from "./Login";
import { Status } from "./Status";
import { FindingPage, Threats } from "./Threats";
import { IpDetail, Traffic } from "./Traffic";
import { useRoute, type Route } from "./util";

const NAV: [string, string][] = [
  ["", "Dashboard"],
  ["exposure", "Exposure"],
  ["traffic", "Traffic"],
  ["threats", "Threats"],
  ["blocklist", "Blocklist"],
  ["status", "Status"],
];

function Page({ route }: { route: Route }) {
  const [section = "", id] = route.parts;
  // Keyed by the path, so a page's local state (filters) starts over when it's reopened.
  switch (section) {
    case "":
      return <Dashboard key={route.path} />;
    case "exposure":
      return <Exposure />;
    case "traffic":
      return <Traffic key={route.path} route={route} />;
    case "ip":
      return id ? <IpDetail key={id} ip={decodeURIComponent(id)} /> : <Traffic route={route} />;
    case "threats":
      return id && /^\d+$/.test(id) ? <FindingPage key={id} id={Number(id)} /> : <Threats key={route.path} route={route} />;
    case "blocklist":
      return <Blocklist />;
    case "status":
      return <Status />;
  }
  return (
    <p className="muted">
      No such page. <a href="#/">Dashboard</a>
    </p>
  );
}

function current(route: Route) {
  const s = route.parts[0] ?? "";
  return s === "ip" ? "traffic" : s;
}

export function App() {
  const client = useQueryClient();
  const health = useQuery({ queryKey: ["health"], queryFn: api.health });
  const session = useQuery({ queryKey: ["session"], queryFn: api.session });
  const logout = useMutation({
    mutationFn: api.logout,
    onSuccess: (s) => {
      client.removeQueries({ predicate: (q) => q.queryKey[0] !== "session" });
      client.setQueryData(["session"], s);
    },
  });
  const route = useRoute();
  const signedIn = !!session.data && (!session.data.auth_enabled || session.data.authenticated);

  // Any 401 (an expired session, or a password change) means: show the login page.
  useEffect(() => {
    const onUnauthorized = () => void client.invalidateQueries({ queryKey: ["session"] });
    window.addEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
    return () => window.removeEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
  }, [client]);

  const s = session.data;
  let page;
  if (!s) page = session.error ? <p className="error">API unreachable.</p> : null;
  else if (s.auth_enabled && !s.authenticated) page = <Login />;
  else page = <Page route={route} />;

  return (
    <main>
      <header className="app-head">
        <a href="#/" className="brand">
          Traffic Cop
        </a>
        {signedIn && (
          <nav className="nav">
            {NAV.map(([section, label]) => (
              <a
                key={section}
                href={`#/${section}`}
                aria-current={current(route) === section ? "page" : undefined}
              >
                {label}
              </a>
            ))}
          </nav>
        )}
        <span
          className={health.data?.status === "ok" ? "pill ok" : "pill bad"}
          title={health.data ? `commit ${health.data.commit}` : undefined}
        >
          {health.isPending
            ? "checking…"
            : health.data
              ? `API ${health.data.version} · ${health.data.commit}`
              : "API down"}
        </span>
        {s?.auth_enabled && s.authenticated && (
          <button type="button" className="plain logout" onClick={() => logout.mutate()}>
            Log out
          </button>
        )}
      </header>
      {s && !s.auth_enabled && (
        <p className="warning">
          No admin password is set, so anyone on your network can view this. Set
          TCOP_ADMIN_PASSWORD to require a login.
        </p>
      )}
      {page}
    </main>
  );
}
