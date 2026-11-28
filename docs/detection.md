# Detection and findings

After every traffic pull (every `TCOP_POLL_SECONDS`), the watcher runs a set of rules over
the last 24 hours. Each rule gives points to IPs that look hostile, and the points add up per
IP:

| Score | Verdict |
|---|---|
| `TCOP_SUSPICIOUS_SCORE` (40) or more | **suspicious** |
| `TCOP_MALICIOUS_SCORE` (100) or more | **malicious** |

An IP that reaches a verdict becomes a **finding**, carrying the evidence: which rules
fired, the paths, user agents and counts behind them. A traffic spike makes a finding for
the hostname instead. Malicious IPs go on the [blocklist](blocklist.md), and new
findings are what alerts (M7) will tell you about.

The `detection` health check shows how many findings are open.

## Rules

| Rule | Fires on | Points |
|---|---|---|
| `feed_hit` | The IP is on a malicious [threat feed](intel.md), or AbuseIPDB is confident it's abusive | 40 for one feed, +20 per extra feed; AbuseIPDB 25%+: 20, 50%+: 40, 90%+: 60 (100 at most) |
| `scanner_ua` | User agent of an attack tool (sqlmap, nikto, nuclei, wpscan, hydra, ...) | 100 |
| | Port or web scanner (masscan, nmap, zgrab, ...) | 60 |
| | Internet survey scanner (Censys, Shodan, Palo Alto Expanse, LeakIX, ...) | 40 |
| | A script or library (python-requests, curl, Go, ...), or no user agent at all | 10 |
| `exploit_path` | Probe paths: `/.env`, `/.git/`, secrets and config files, backups, WordPress, phpMyAdmin, PHP shells, PHPUnit, `cgi-bin`, path traversal, injection (`${jndi:`, `;wget`, ...), Spring actuator, router and VPN appliance exploits, admin consoles, the Docker API | 20 to 80 per kind of probe; the kinds add up |
| `brute_force` | `TCOP_BRUTE_FORCE_THRESHOLD` (10) or more 401/403 responses on one hostname from one IP within 10 minutes | 60; 100 at five times the threshold |
| `enumeration` | `TCOP_ENUMERATION_THRESHOLD` (20) or more different paths answered 404 for one IP within 10 minutes | 40; 80 at five times the threshold |
| `geo` | A country outside `TCOP_HOME_COUNTRIES` | 10 |
| | The first visit from a country to a hostname (once the hostname has 3 days of history) | 10 |
| `unknown_host` | Requests for a hostname no tunnel serves (old names from certificate logs, guessing) | 20 |
| `cf_blocked` | Cloudflare already blocked or challenged the IP | 10 |
| `volume_spike` | A hostname gets `TCOP_SPIKE_FACTOR` (5) times its usual requests or bytes for that hour of the day (at least 1,000 requests or 500 MB), against the same hour on the previous 7 days. Needs 3 days of history. A **hostname** finding | 40 |

So one probe for `/.env` is suspicious, and so is an IP on a threat feed. sqlmap, or a
handful of different probes, is malicious. Low-point rules such as `geo` and `cf_blocked`
only add context to the others.

The probe paths and user agents are in
[`backend/src/tcop/detect/rules.py`](../backend/src/tcop/detect/rules.py).

With the optional [LAN sensor](lan-traffic.md#detection), five more rules score LAN
connections and the NAS's outbound connections the same way: `lan_new_device`,
`lan_port_scan`, `lan_brute_force`, `lan_spike` and `outbound_bad_ip`.

## Tuning

- **`TCOP_HOME_COUNTRIES`**: where your own visitors are (`US` or `US,CA`). Blank turns the
  home country part of `geo` off.
- **`TCOP_ALLOW_IPS`**: IPs and networks that are never scored, comma separated, as with
  the [allowlist](blocklist.md#the-allowlist-always-wins). The NAS's own WAN IP (from the
  [WAN check](exposure.md)) never is, since visits from home come from it; allowed IPs don't
  count towards hostname spikes either.
- **`TCOP_RULE_WEIGHTS`**: multiplies a rule's points, as `rule=weight` pairs
  (`geo=0.5,volume_spike=0`). 0 turns a rule off.
- **`TCOP_EXTRA_PROBE_PATHS`**: more probe paths for `exploit_path`, as regular
  expressions, comma separated, matched anywhere in the path and ignoring case. Each can have
  its points after `=` (default 30): `/secret-admin=50,^/old-app/`.
- `TCOP_SUSPICIOUS_SCORE`, `TCOP_MALICIOUS_SCORE`, `TCOP_BRUTE_FORCE_THRESHOLD`,
  `TCOP_ENUMERATION_THRESHOLD` and `TCOP_SPIKE_FACTOR` as above.

A setting detection can't use (an unknown rule name, a bad pattern) shows as an error on the
`detection` health check.

## Findings

- A finding is **open** until you acknowledge it. It keeps the worst score it reached, and
  that score's evidence.
- Turning from suspicious to malicious marks it for a new alert.
- Once **acknowledged**, only traffic after the acknowledgement counts. If the IP comes back
  and scores again, the finding **reopens**.
- Findings are kept for `TCOP_FINDING_RETENTION_DAYS` (365) after the IP was last seen.

On its first run, detection also scores the traffic already stored, a day at a time, so past
attacks show up as findings straight away. Those are marked as already alerted, since
they're history.

Counts are Cloudflare's estimates (busy periods are sampled), so thresholds are approximate.

## API

| Request | Returns |
|---|---|
| `GET /api/findings` | Findings, newest activity first. Filters: `status` (open, acknowledged), `verdict` (suspicious, malicious), `kind` (ip, host, lan, lan_port, outbound), `q` (part of the IP or hostname); `limit`, `offset` |
| `GET /api/findings/<id>` | One finding with its evidence and its newest 200 requests |
| `POST /api/findings/<id>/ack` | Acknowledges it |
| `GET /api/ip/<ip>` | Everything known about one IP ([threat intel](intel.md)) |
