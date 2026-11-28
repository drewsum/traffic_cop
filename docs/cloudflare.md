# Cloudflare

Every service Traffic Cop watches is exposed through a Cloudflare Tunnel. `cloudflared` dials
out from the NAS, so the NAS only ever sees Cloudflare's addresses; the real visitor data lives
at Cloudflare. Traffic Cop reads it from two APIs:

- the **GraphQL Analytics API**, for traffic (`httpRequestsAdaptiveGroups`) and Cloudflare's
  own security events (`firewallEventsAdaptive`)
- the **REST API**, for zones, tunnels and their ingress rules, DNS, and (optionally) the
  custom IP list the blocklist syncs into

## The API token

Create it at **My Profile → API Tokens → Create Token → Custom token**:

| Scope | Permission | Used for |
|---|---|---|
| Zone → Analytics | Read | traffic and security events |
| Zone → DNS | Read | hostnames that point at tunnels (stale DNS records) |
| Account → Cloudflare Tunnel | Read | tunnels, their status and ingress rules |
| Account → Account Filter Lists | Edit | only for the optional block list sync (`TCOP_CF_BLOCK_LIST_ID`) |
| Account → Access: Apps and Policies | Read | optional: which hostnames ask for a login ([exposure.md](exposure.md#cloudflare-access)) |

Limit **Zone Resources** to the zones to watch, and **Account Resources** to your account.
Put the token in `TCOP_CF_API_TOKEN`.

Blocking is opt-in: the sync only fills a custom IP list, and nothing is blocked until you add
the one WAF rule that blocks it (`ip.src in $traffic_cop_block`, steps in
[blocklist.md](blocklist.md)). Without the Filter Lists permission the token can't change
anything in your account.

The **account ID** (`TCOP_CF_ACCOUNT_ID`) is on any zone's **Overview** page, in the right-hand
column under *API*. Zone and tunnel IDs are optional: blank `TCOP_CF_ZONE_IDS` and
`TCOP_CF_TUNNEL_IDS` mean every zone and tunnel the token can see.

## What the Free plan gives

Measured against a Free plan zone in November 2026 (issue #4):

| | `httpRequestsAdaptiveGroups` | `firewallEventsAdaptive` |
|---|---|---|
| Retention (`notOlderThan`) | 31 days | 31 days |
| Longest window per query (`maxDuration`) | 30 days | 30 days |
| Rows per query (`maxPageSize`) | 10,000 | 10,000 |
| Fields per query | 40 | |

**Available on Free:** `clientIP` (the real visitor, not a tunnel address),
`clientCountryName` (an ISO code; `XX` unknown, `T1` Tor), `clientRequestHTTPHost`,
`clientRequestPath`, `clientRequestHTTPMethodName`, `clientRequestHTTPProtocol`,
`edgeResponseStatus`, `userAgent`, `datetimeMinute`, the sums of `edgeResponseBytes` and
`edgeRequestBytes`, and the average `sampleInterval`. Security events add `rayName`, `action`,
`source` and `ruleId`.

**Not on Free:** `clientAsn` and `clientASNDescription` (the query fails with an `authz`
error). Traffic Cop looks the network owner up in a local GeoIP database instead (#17).

## Sampling

On busy minutes Cloudflare stores a sample of requests, and reports how many each sampled row
stands for in `sampleInterval` (1: every request was kept). In this dataset `count` and the
byte sums come back **already scaled up** by it: a group with `sampleInterval` 2 reports
`count` 2 and twice the bytes of the one sampled request. Traffic Cop stores those numbers as
they are, plus the sample interval, so counts on sampled minutes are estimates. A home NAS
rarely gets sampled at all; the highest interval seen in a week was 20.

## How ingest works

The watcher polls every `TCOP_POLL_SECONDS` (300):

1. Each zone and dataset has a cursor in `sync_cursor`: everything before it is stored.
2. A poll asks from 15 minutes before the cursor (analytics arrive a few minutes late) up to the
   last whole minute, in 6-hour chunks.
3. Each chunk replaces that zone's rows in that window in one transaction, so asking for a
   window twice never double-counts.
4. A chunk that comes back with a full page (10,000 rows) is split in half and asked again,
   down to single minutes.
5. On the first start there's no cursor, so it backfills `TCOP_RETENTION_DAYS` (30), 6 days
   per poll.

Hostnames are lowercased and lose any port (`camaro.example.com:443` happens).

All calls share one rate limiter: at most 250 per 5 minutes, under Cloudflare's 300 GraphQL
queries per 5 minutes. HTTP 429 and server errors are retried with backoff; a rejected token
isn't.

The `cloudflare` health check (Status page, `/api/status`) is an error when the token is
rejected, a warning when rate limited, when a poll fails, or when no request has arrived for
24 hours, and ok otherwise.

## Retention

Once a day the watcher deletes `requests` and `security_events` rows older than
`TCOP_RETENTION_DAYS` (30 by default, 31 at most, since Cloudflare can't backfill further).

## Test fixtures

`backend/tests/fixtures/cloudflare/` holds real responses with every public IP, hostname and ID
replaced (documentation ranges `203.0.113.0/24` and `2001:db8::/32`, `example.com`), and
connection details dropped. `graphql_firewall_events.json` is synthetic: the zone had no
security events when the fixtures were captured.
