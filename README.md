# Traffic Cop

Watches who reaches the NAS from the internet. Every exposed service sits behind a
Cloudflare Tunnel, so Traffic Cop reads its data from Cloudflare:

![The dashboard: the traffic-light masthead with a live request ticker, totals and requests per hour (demo data)](docs/images/dashboard.png)

- **Exposure**: each tunnel hostname, the `host:port` it forwards to and the container behind
  it, whether Cloudflare Access asks for a login first (and admin UIs that don't), each
  cloudflared connector's health, stale DNS, ports open on the LAN without a tunnel, and
  anything open on the WAN IP ([docs/exposure.md](docs/exposure.md))
- **Traffic**: 30 days of requests per minute (client IP, country, host, path, status, bytes)
- **LAN traffic** (optional): a privileged sensor, off by default, reads the NAS's connection
  tracking, for which LAN devices use which NAS ports, LAN port scans, password guessing and
  spikes, and the NAS's own connections to IPs on threat feeds
  ([docs/lan-traffic.md](docs/lan-traffic.md))
- **Threat intel**: daily IP threat feeds, each visitor's network from local GeoIP, and
  optional AbuseIPDB lookups for IPs that look bad ([docs/intel.md](docs/intel.md))
- **Detection**: rules score every visitor over the last 24 hours (exploit probes, scanner
  user agents, brute force, URL guessing, threat feeds, geography, traffic spikes); IPs that
  cross a threshold become findings to acknowledge ([docs/detection.md](docs/detection.md))
- **Blocklist**: malicious IPs plus your own entries, minus an allowlist, as a token-protected
  feed and optionally synced to a Cloudflare IP list that a WAF rule blocks
  ([docs/blocklist.md](docs/blocklist.md))
- **Web UI**: a dashboard under an amber traffic-light masthead (green all clear, amber
  suspicious, red malicious) with a live request ticker; the exposure inventory; a searchable
  traffic log with CSV and JSON export and a page per IP; findings with their evidence, to
  acknowledge, block or allow; the blocklist and allowlist; and the app's own health
- **Alerts**: email (or any Apprise service) for new findings, exposure changes and health
  problems, batched and capped per hour, plus an optional daily digest
  ([docs/notifications.md](docs/notifications.md))
- **Metrics**: a token-protected `/metrics` endpoint for Prometheus and Grafana
  ([docs/metrics.md](docs/metrics.md))

Same family, stack and deploy flow as `nas_scanner` and `network_mapper`. The issues and
milestones on GitHub hold the plan.

## Layout

| Path | What |
|---|---|
| `backend/` | Python 3.12 package `tcop` (FastAPI, SQLAlchemy, Alembic), managed with uv |
| `web/` | React + Vite + TypeScript UI, served by the API in production |
| `deploy/portainer-compose.yml` | The server stack Portainer deploys |
| `docker-compose.yml` | The dev stack |
| `docs/` | [Deploying](docs/deploy-portainer.md), [Cloudflare](docs/cloudflare.md), [exposure](docs/exposure.md), [threat intel](docs/intel.md), [detection](docs/detection.md), [LAN traffic](docs/lan-traffic.md), [blocklist](docs/blocklist.md), [notifications](docs/notifications.md), [metrics](docs/metrics.md), [backups](docs/backups.md), [security](docs/security.md) |

One image runs every role: `tcop migrate | api | watcher | backup | restore`. A
`docker-socket-proxy` sidecar gives the watcher read-only access to the container list.

## Run it locally

```sh
cp .env.example .env   # then fill it in
docker compose up --build
```

- API and built UI: http://localhost:8020
- Vite dev server with hot reload: http://localhost:5175
- Postgres: 127.0.0.1:5435 (loopback only)

Secrets can stay outside the repo: set `TCOP_SECRETS_FILE` in `.env` to another env file
(such as `~/.traffic_cop/.env` with the `TCOP_CF_*` values), and the dev stack loads it too.

## Tests

GitHub Actions runs the same checks (`.github/workflows/ci.yml`) on every pull request and
before every release; nothing is published unless they pass. Locally:

```sh
scripts/test.sh            # ruff, pytest (with DB tests), web lint and build
scripts/test.sh -k auth    # extra arguments go to pytest
uvx pre-commit install     # once: lint and unit tests on every commit
```

`scripts/test.sh` starts the compose `db` container and runs the DB tests against a separate
`tcop_test` database, so dev data is never touched. Without `TCOP_TEST_DATABASE_URL` (plain
`uv run pytest` in `backend/`), DB tests are skipped.

## Deploy

Every push to main runs `.github/workflows/release.yml`. Once the checks pass, it builds the
image, pushes `ghcr.io/drewsum/traffic_cop:sha-<commit>`, rewrites the tag in
`deploy/portainer-compose.yml` in a `[skip ci]` commit, and moves the `deploy` branch there.
Portainer runs a Git stack on `refs/heads/deploy` with GitOps polling, so it redeploys only
onto images that exist. The API pill in the UI header shows the running commit.

Setting the stack up from scratch, the variables it needs and rolling back are in
[docs/deploy-portainer.md](docs/deploy-portainer.md); backups and restoring in
[docs/backups.md](docs/backups.md); how the containers are locked down and what leaves the NAS
in [docs/security.md](docs/security.md).
