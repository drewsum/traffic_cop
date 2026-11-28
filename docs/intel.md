# Threat intel

What's known about each visitor beyond its requests: whether it's on a threat feed, its
network, and (optionally) its AbuseIPDB report. The [detection rules](detection.md) score IPs with it.
`GET /api/ip/<ip>` shows all of it for one IP; `GET /api/intel` shows the feeds and the
AbuseIPDB budget.

## Threat feeds

The watcher downloads free IP reputation lists once a day and stores their networks in
Postgres, where an IP is matched against all of them at once (`network >>= ip`, through a
GiST index). Nothing about your visitors is sent anywhere to do this.

| Feed | What it lists | Kind |
|---|---|---|
| `firehol_level1` | [FireHOL level 1](https://iplists.firehol.org/?ipset=firehol_level1): attackers, malware and botnet hosts, from several lists | malicious |
| `spamhaus_drop` | [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/), IPv4 and IPv6: networks run by criminals | malicious |
| `blocklist_de` | [blocklist.de](https://www.blocklist.de/en/export.html) all: IPs reported for SSH, mail, web and login attacks in the last 48 hours | malicious |
| `cins_army` | [CINS Army](https://cinsscore.com/#list): IPs with a poor reputation in Sentinel IPS | malicious |
| `et_compromised` | [Emerging Threats](https://rules.emergingthreats.net/blockrules/) compromised hosts | malicious |
| `tor_exits` | [Tor exit nodes](https://check.torproject.org/torbulkexitlist) | tor |

A **malicious** hit counts against an IP. A **tor** hit only tags it: Tor users aren't
attackers by default, though attacks do come through Tor.

- `TCOP_INTEL_FEEDS` picks feeds by name, comma separated. Blank uses all of them; `none`
  turns feeds off.
- `TCOP_INTEL_EXTRA_FEEDS` adds your own, as `name=url` pairs, comma separated
  (`mylist=https://example.com/bad-ips.txt`). Each is a text list of IPs or CIDRs, one per
  line, with `#` or `;` comments; it counts as malicious.

Private, reserved and other non-public networks in a feed are skipped (FireHOL level 1 lists
the bogons, such as `192.168.0.0/16`, which would otherwise flag your own LAN), and so is
anything larger than a /8 (IPv4) or a /16 (IPv6).

A failed download keeps the feed's previous list, puts a warning on the `feeds` health check,
and is retried an hour later.

## GeoIP: network and country

Cloudflare's Free plan doesn't give the visitor's network (ASN), so it comes from a local
GeoIP database. The watcher fills in every new request's `asn` and `asn_org` within five
minutes, and its country when Cloudflare didn't know it (`XX`). Each IP is looked up once
and cached in `ip_intel`.

The databases are downloaded into a Docker volume (`geoip`, mounted at `/geoip`) and kept
current:

- **DB-IP Lite** country and ASN, by default: no account needed, a new release each month.
  [IP Geolocation by DB-IP](https://db-ip.com), licensed
  [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
- **MaxMind GeoLite2** country and ASN, with a free license key in
  `TCOP_MAXMIND_LICENSE_KEY`: updated twice a week, fetched every `TCOP_GEOIP_REFRESH_DAYS`
  (7). If MaxMind can't be reached the installed copy stays, and DB-IP is used only when
  there's nothing installed yet.

The `geoip` health check warns when there's no database yet or an update failed.

## AbuseIPDB (optional)

With a free [AbuseIPDB](https://www.abuseipdb.com/account/api) key in
`TCOP_ABUSEIPDB_API_KEY`, the watcher looks up IPs that already look bad, never every
visitor: IPs seen in the last day that have a [finding](detection.md), are on a malicious
feed, or that Cloudflare's security features acted on, the worst first (highest finding
score, then most feeds, then blocked, then busiest). The result feeds back into the
`feed_hit` rule.

- Up to `TCOP_ABUSEIPDB_DAILY_LIMIT` (1,000, the free plan's) lookups per UTC day, counted
  in the database so a restart doesn't spend the budget twice; at most 100 every 10 minutes.
- Each result is kept for 7 days before the IP is looked up again.
- A 429 from AbuseIPDB, or its quota for the key running out, pauses lookups until its reset
  time. A rejected key is an error on the `abuseipdb` health check.

## Retention

What's known about an IP is forgotten once it hasn't been looked up for
`TCOP_FINDING_RETENTION_DAYS` (365); it's looked up again if the IP comes back.
