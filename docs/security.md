# Security

Traffic Cop watches what's exposed to the internet, so it's built to expose nothing itself, to
need nothing beyond read access almost everywhere, and to run with as few privileges as it can.

## What it can change

Almost nothing outside its own database:

- **Cloudflare:** read-only, except the optional block list sync. With
  `TCOP_CF_BLOCK_LIST_ID` set and the token's *Account Filter Lists: Edit* permission, it adds
  and removes its own items in that one list (items you added by hand are left alone). It never
  creates or edits WAF rules, DNS, tunnels or anything else; the rule that blocks the list is
  one you add ([blocklist.md](blocklist.md)). Leave that permission off the token and the sync
  can't change anything.
- **Docker:** the watcher reaches Docker only through `docker-proxy`, which allows listing
  containers (`GET /containers/*`) and refuses every other call, including any `POST`. The app
  containers never get the Docker socket.
- **The NAS:** no host paths are mounted except the app's own dataset. The LAN check opens a
  TCP connection to each port on `TCOP_NAS_HOST` and closes it; it sends no data.

## What leaves the NAS

| Where | What's sent | When |
|---|---|---|
| Cloudflare API | Analytics, tunnel, DNS, zone and Access application queries; the block list contents if the sync is on | every `TCOP_POLL_SECONDS` |
| cloudflared's metrics port (on the `tcop_cloudflared` network, or your LAN) | nothing: the metrics are read | every minute |
| `1.1.1.1/cdn-cgi/trace` | an ordinary HTTPS request, to learn the WAN IP | every 6 hours, with `TCOP_WAN_CHECK` on |
| Shodan InternetDB | the WAN IP | every 6 hours, with `TCOP_WAN_CHECK` on |
| AbuseIPDB | visitor IPs that already look bad, worst first, within the daily budget | only with `TCOP_ABUSEIPDB_API_KEY` |
| FireHOL, Spamhaus, blocklist.de, CINS, Emerging Threats, Tor Project | nothing about you: the lists are downloaded | daily |
| DB-IP / MaxMind | nothing about you (MaxMind gets your license key): the GeoIP databases are downloaded | weekly |
| Your Apprise services (email) | IPs, countries, networks, hostnames, rule summaries, request counts | on alerts and the digest |

Notifications never include tokens, passwords or request bodies (Cloudflare doesn't provide
bodies). Email providers store what they deliver.

## Containers

| Container | Runs as | Capabilities | Filesystem |
|---|---|---|---|
| `api` | tcop (uid 10001) | none | read-only, `/tmp` in memory |
| `migrate` | tcop | none | read-only, `/tmp` in memory |
| `watcher` | tcop | none | read-only, `/tmp` in memory, the `geoip` volume |
| `backup` | root at start, then tcop | none after start | read-only, `/tmp` in memory, `backups/` |
| `docker-proxy` | its image's user | none | read-only, `/run` and `/tmp` in memory, `docker.sock` read-only |
| `db` | root at start, then postgres | `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETUID`, `SETGID` | the data directory |
| `sensor` (optional, off by default) | root | `NET_ADMIN`, on the host network | read-only, `/tmp` in memory |

Every container has `no-new-privileges` (no setuid binary can raise privileges), a process
limit, a memory limit, and log rotation (10 MB x 3). No container in the main stack needs host
networking, `NET_RAW` or any added capability to do its job.

- **The LAN sensor** ([lan-traffic.md](lan-traffic.md)) is the exception, and so it has 0
  replicas (compose never creates it) unless you set `TCOP_SENSOR_ENABLED=1`. Reading
  conntrack events takes `NET_ADMIN` in the host's network namespace. It gets none of the
  app's environment: no database access and no secret but
  `TCOP_SENSOR_TOKEN`, which only lets it POST flow counts to `/sensor/report`; five wrong
  tokens from one address lock it out for a few minutes, as for the other tokens.

- **The backup service** starts as root only to hand `backups/` to the tcop user, then
  switches to it with `setpriv`. Dumps are readable by uid 10001 only.
- **The database** uses the official image's start-up, which needs root to set up its
  directory before dropping to the postgres user. Every capability beyond what that takes is
  dropped.
- **Ports.** Only the api's port is published. The database and the Docker proxy are reachable
  from inside the stack only.

## Secrets

All secrets come from environment variables: the Portainer stack's, or an `.env` outside the
repo (`TCOP_SECRETS_FILE`) for development. None are in the image or the repo, and the app
doesn't log them: HTTP client request logging is off (MaxMind's key travels in a URL), and the
api's access log redacts the feed and metrics tokens.

| Secret | What it's for |
|---|---|
| `POSTGRES_PASSWORD` | The database. Only containers in the stack can reach it. |
| `TCOP_ADMIN_PASSWORD` | The web UI and API. Set it: without it anyone on the LAN can use both, and the UI says so. |
| `TCOP_CF_API_TOKEN` | Cloudflare. Give it only the permissions in [cloudflare.md](cloudflare.md#the-api-token), limited to your zones and account. |
| `TCOP_FEED_TOKEN` | Reading the blocklist feed. It grants nothing else. |
| `TCOP_METRICS_TOKEN` | Reading `/metrics` ([metrics.md](metrics.md)). It grants nothing else. |
| `TCOP_ABUSEIPDB_API_KEY`, `TCOP_MAXMIND_LICENSE_KEY` | Free accounts; each key can only look things up or download. |
| `TCOP_APPRISE_URLS` | Notification services; the URLs embed passwords or tokens (for Gmail, an app password, not your account password). |

`pg_dump` and `pg_restore` get the database password through `PGPASSWORD` in their
environment, never on the command line. Token comparisons are constant-time.

## Logging in

- **One admin password.** A login gets a session cookie that is `HttpOnly`,
  `SameSite=Strict`, and `Secure` when the request came over HTTPS. It's signed with a key that
  combines a random secret in the database with the password, so changing the password logs
  everyone out. Sessions last `TCOP_SESSION_DAYS` (30).
- **Lockout.** Five failed logins from one address within five minutes lock that address out
  for a few minutes.
- **No cross-site requests.** The API only takes JSON bodies, which browsers won't send to
  another site without CORS (and Traffic Cop allows none), so other sites can't act with your
  session.
- **Headers.** Every response says the page may not be framed, must not be MIME-sniffed, and
  sends no referrer to other sites.
- **What's public.** Without a session, only `/api/health` (status and the running commit), the
  login flow, `/feed/blocklist.txt` with the feed token and `/metrics` with the metrics token
  answer.

**Don't put the UI behind the Cloudflare Tunnel without Cloudflare Access in front of it.** It
lists every exposed service, visitor IPs and your WAN IP; it's meant for the LAN.

## HTTPS through a reverse proxy

Traffic Cop serves plain HTTP. For HTTPS, put a reverse proxy in front of it and tell Traffic
Cop to trust that proxy's `X-Forwarded-For` and `X-Forwarded-Proto` headers:

```sh
TCOP_TRUSTED_PROXIES=<the proxy's address, as the api container sees it>
TCOP_PUBLIC_URL=https://tcop.home.example   # for links in notifications
```

With that set, login cookies get the `Secure` flag, and the lockout counts real client
addresses instead of the proxy's. The value is a comma-separated list of addresses or CIDRs.
If the proxy runs on the TrueNAS host itself, publish the port on loopback only
(`TCOP_API_PUBLISH_PORT=127.0.0.1:8020`), so the LAN can reach the UI only through the proxy.

## Reporting a problem

Open an issue on [GitHub](https://github.com/drewsum/traffic_cop/issues). The repo is public,
so leave out your hostnames, IPs and tokens.
