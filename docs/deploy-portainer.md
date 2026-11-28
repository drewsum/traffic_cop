# Deploying on TrueNAS with Portainer (GitOps)

The server runs Traffic Cop as a Portainer **Git-repository stack** from
`deploy/portainer-compose.yml`, with **GitOps updates** turned on. Nothing is built on the NAS:
GitHub Actions builds the image and publishes it to GHCR.

```
push to main ──► Actions: ci checks ──► build + push ghcr.io/drewsum/traffic_cop:sha-<short>
                                          │
                                          └─► commit "deploy: sha-<short> [skip ci]"
                                              (rewrites the image: line in portainer-compose.yml)
                                              and move the deploy branch to it
Portainer polls the deploy branch every 5 min ──► sees the new commit ──► pulls, redeploys
```

Portainer tracks the `deploy` branch, which only ever points at a tag-bump commit, so it never
deploys a commit before its image exists. Don't commit to `deploy` by hand; the release
workflow moves it. The API pill in the UI header shows the running commit, so you can see when
a redeploy has landed.

| Service | Purpose |
|---|---|
| `db` | PostgreSQL 16, data in `${TCOP_DATA_DIR}/db` |
| `migrate` | one-off: applies migrations, then exits |
| `api` | API and UI on `${TCOP_API_PUBLISH_PORT}` (8020) |
| `watcher` | every background job: Cloudflare ingest, exposure checks, threat feeds and GeoIP, detection, the blocklist and its sync, retention, notifications |
| `docker-proxy` | read-only container list for the watcher, so the app never gets the Docker socket |
| `backup` | a `pg_dump` every `TCOP_BACKUP_INTERVAL_HOURS` into `${TCOP_DATA_DIR}/backups` ([backups.md](backups.md)) |

The stack also defines the optional LAN traffic `sensor`, the one privileged container. It
has 0 replicas, so it isn't created, until you set `TCOP_SENSOR_ENABLED=1`; see
[lan-traffic.md](lan-traffic.md#deploying-it).

## One-time setup

1. **Dataset.** Create a dataset for the app (Generic preset), e.g.
   `/mnt/<pool>/apps/traffic_cop`. The `db` container creates and owns `db/` inside it on first
   start, and the `backup` container creates `backups/`.
2. **Cloudflare token.** Make the API token and note the account ID
   ([cloudflare.md](cloudflare.md#the-api-token)).
3. **Secrets.** Pick a database password, an admin password for the UI, and (for the blocklist
   feed) a long random `TCOP_FEED_TOKEN`, e.g. `openssl rand -hex 32`.

The repo and the GHCR package are both public, so Portainer needs no credentials.

<details>
<summary>If the repo or package is ever made private</summary>

- **Git stack:** turn on *Authentication* in the stack, with your GitHub user name and a
  [fine-grained PAT](https://github.com/settings/personal-access-tokens/new) limited to this
  repository with **Contents: Read-only**.
- **Image:** in Portainer, **Registries → Add registry → Custom registry**: URL `ghcr.io`,
  user name your GitHub user, password a classic PAT with only **`read:packages`** (GHCR
  doesn't take fine-grained tokens). Portainer then uses it for every `ghcr.io` pull.

</details>

## Creating the stack

In Portainer: **Stacks → Add stack → Repository**.

- Repository URL: `https://github.com/drewsum/traffic_cop`. Reference: `refs/heads/deploy`.
- Authentication: off.
- Compose path: `deploy/portainer-compose.yml`.
- **GitOps updates: on.** Mechanism *Polling*, interval `5m`. Turn **Re-pull image** on and
  **Force redeployment** off.
- Environment variables: the ones below, plus any setting from `.env.example` you want to
  change. The dev-only `TCOP_SECRETS_FILE`, `TCOP_WEB_PUBLISH_PORT` and `TCOP_DB_PUBLISH_PORT`
  aren't used.

The compose file passes each setting to the containers explicitly as `${VAR:-}`, because
Portainer doesn't write a `stack.env` that compose can read for Git stacks. When you add a new
`TCOP_*` setting to the app, add it to `x-tcop-env` in `deploy/portainer-compose.yml` too.

Deploy, then check that `db`, `api`, `watcher`, `docker-proxy` and `backup` are healthy and
`migrate` exited with code 0. The UI is at `http://<truenas-host>:8020`.

## Environment variables

| Variable | Purpose |
|---|---|
| `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB` | The database. Required. |
| `TCOP_DATA_DIR` | Host path of the app dataset (database in `db/`, backups in `backups/`). Required. |
| `TCOP_CF_API_TOKEN`, `TCOP_CF_ACCOUNT_ID` | Cloudflare ([cloudflare.md](cloudflare.md)). Without them nothing is pulled. |
| `TCOP_ADMIN_PASSWORD` | The UI and API login. Set it: without one, anyone on the LAN can use both, and the UI says so. |
| `TCOP_HOME_COUNTRIES` | Countries your own visitors come from, e.g. `US,CA` ([detection.md](detection.md)). |
| `TCOP_NAS_HOST` | The NAS's LAN address, for the LAN port scan ([exposure.md](exposure.md)). |
| `TCOP_FEED_TOKEN` | Turns on the blocklist feed ([blocklist.md](blocklist.md)). |
| `TCOP_APPRISE_URLS`, `TCOP_PUBLIC_URL` | Email alerts ([notifications.md](notifications.md)). |
| `TCOP_METRICS_TOKEN` | Turns on `/metrics` for Prometheus ([metrics.md](metrics.md)). |
| `TCOP_CLOUDFLARED_METRICS` | cloudflared connectors to read, when they aren't on the `tcop_cloudflared` network and don't publish a port ([exposure.md](exposure.md#cloudflared)). |
| `TCOP_SENSOR_ENABLED`, `TCOP_SENSOR_TOKEN` | Run the optional LAN sensor ([lan-traffic.md](lan-traffic.md)). |
| `TZ` | Time zone for the daily digest and logs, e.g. `America/Chicago` (default UTC). |
| `TCOP_API_PUBLISH_PORT` | Host port for the UI (default 8020; network_mapper uses 8000, nas_scanner 8010). `127.0.0.1:8020` publishes it on loopback only, for a reverse proxy on the host. |
| `TCOP_IMAGE` | Override the image, e.g. to pin an older `sha-` tag. Normally unset. |
| `TCOP_APP_MEMORY_LIMIT` / `TCOP_DB_MEMORY_LIMIT` | Memory per app container / for Postgres (default `512m` / `1g`). |

## Health

Every long-running container has a Docker health check: the api answers `/api/health`, and the
watcher and backup touch a heartbeat file that must stay fresh. Inside the app, **Status**
shows each job's own check (Cloudflare ingest, tunnels, the LAN and WAN checks, feeds, GeoIP,
detection, the blocklist sync, the backup, the LAN sensor), and a check that stays in trouble for 30 minutes
sends an alert.

How the containers are locked down is in [security.md](security.md).

## Rolling back

Either revert the offending commit on `main` (a new image is built and deployed), or set
`TCOP_IMAGE=ghcr.io/drewsum/traffic_cop:sha-<older>` in the stack's environment variables and
update the stack. Every `sha-` tag stays in GHCR. A rollback across a database migration needs
the backup from before it ([backups.md](backups.md)).
