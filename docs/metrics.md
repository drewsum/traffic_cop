# Prometheus metrics

`GET /metrics` serves Traffic Cop's numbers in Prometheus' text format, for Grafana dashboards
and Alertmanager rules. It's off until `TCOP_METRICS_TOKEN` is set, and it answers only with
that token, separate from the UI password:

```sh
openssl rand -hex 24   # a token; put it in TCOP_METRICS_TOKEN
```

```yaml
# prometheus.yml
scrape_configs:
  - job_name: traffic_cop
    scrape_interval: 60s
    authorization:
      credentials: <TCOP_METRICS_TOKEN>
    static_configs:
      - targets: ["<truenas-host>:8020"]
```

(`?token=...` works too, for scrapers that can't send a header; the access log hides it.) Five
wrong tokens from one address within five minutes lock that address out for a few minutes.

## What's in it

Traffic arrives from Cloudflare in 5-minute batches and is pruned after 30 days, so traffic
numbers are gauges over a window, computed at each scrape, not counters. Graph them as they
are; `rate()` doesn't apply.

| Metric | Labels | What |
|---|---|---|
| `tcop_build_info` | `version`, `commit` | 1, for the running build |
| `tcop_requests_24h` | `host` | Requests over the last 24 whole hours (Cloudflare's sampled estimate) |
| `tcop_requests_1h` | `host` | Requests in the last hour |
| `tcop_bytes_out_24h` | `host` | Bytes served over the last 24 whole hours |
| `tcop_visitors_24h` | | Distinct client IPs over the last 24 whole hours |
| `tcop_findings_open` | `verdict` | Open findings, `suspicious` and `malicious` |
| `tcop_health_status` | `check`, `status` | 1 for each check's current status (`ok`, `warning`, `error`, `disabled`), 0 for the others |
| `tcop_tunnel_up` | `tunnel` | 1 when Cloudflare reports the tunnel connected |
| `tcop_tunnel_connections` | `tunnel` | Its connections, as Cloudflare reports |
| `tcop_hostnames_exposed` | | Hostnames with an ingress rule |
| `tcop_hostnames_access_login` | | Of those, behind a Cloudflare Access login |
| `tcop_admin_uis_open` | | Admin UIs reachable without an Access login ([exposure.md](exposure.md#cloudflare-access)) |
| `tcop_lan_ports_open` | | Ports open on the NAS |
| `tcop_wan_ports_open` | | Ports the internet sees open on the WAN IP (should be 0) |
| `tcop_blocklist_entries` | `source` | Blocklist entries in force, `auto` and `manual` |
| `tcop_ingest_lag_seconds` | `zone`, `dataset` | How far behind now the Cloudflare pull is |
| `tcop_notifications_24h` | `ok` | Notifications tried in the last 24 hours |
| `tcop_cloudflared_up` | `connector` | 1 when the connector's metrics answer and it has connections ([exposure.md](exposure.md#cloudflared)) |
| `tcop_cloudflared_connections` | `connector` | Its connections to Cloudflare's edge |
| `tcop_cloudflared_requests_total` | `connector` | Counter: requests it proxied (cloudflared's own, reset when it restarts) |
| `tcop_cloudflared_request_errors_total` | `connector` | Counter: requests that couldn't reach the service |
| `tcop_cloudflared_rtt_milliseconds` | `connector` | Smoothed round-trip time to the edge |
| `tcop_lan_connections_1h` | `proto`, `port` | LAN connections per NAS port in the last hour, from the [LAN sensor](lan-traffic.md) |
| `tcop_sensor_report_age_seconds` | | Seconds since the LAN sensor's last report (absent before the first) |

Some alert rules to start from:

```yaml
groups:
  - name: traffic_cop
    rules:
      - alert: TrafficCopMaliciousFinding
        expr: tcop_findings_open{verdict="malicious"} > 0
      - alert: TrafficCopCheckFailing
        expr: tcop_health_status{status="error"} == 1
        for: 30m
      - alert: TunnelConnectorDown
        expr: tcop_cloudflared_up == 0
        for: 2m
      - alert: WanPortOpen
        expr: tcop_wan_ports_open > 0
```

Traffic Cop already emails these itself ([notifications.md](notifications.md)); the metrics are
for when you'd rather everything went through Alertmanager, or want the history in Grafana.
