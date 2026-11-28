# LAN traffic (the conntrack sensor)

Everything else in Traffic Cop sees the internet's traffic at Cloudflare. Services that are
reachable on the LAN only (SMB shares, SSH, the TrueNAS UI, apps on published ports) have no
Cloudflare in front of them, so the optional **sensor** reads the NAS's own connection
tracking instead: the kernel's record of every TCP connection and UDP flow to and from the
NAS. With it, Traffic Cop shows which LAN devices use which NAS ports, spots port scans,
password guessing and unusual spikes on the LAN, and checks the NAS's own outbound
connections against the [threat feeds](intel.md).

It's off unless you turn it on. It is the only privileged part of the app, so it's its own
container that does one thing, and the stack doesn't create it until you ask for it.

## What it records

The sensor follows `conntrack -E` (events over netlink, so it catches connections too short
for a table poll), and keeps two kinds of flow:

| Direction | Kept when | Recorded as |
|---|---|---|
| **in** | A LAN client (an address in `TCOP_SENSOR_SUBNETS`) connects to one of the NAS's own addresses | the client's IP, the NAS port, tcp/udp |
| **out** | The NAS, or one of its containers, connects to a public internet address | the remote IP, its port, tcp/udp |

Everything else is ignored: container-to-container traffic, containers reaching the NAS
(cloudflared forwarding to a service, for one), the NAS talking to other LAN devices, and
internet clients arriving through a port forward. The NAS's own addresses are read from its
interfaces every 5 minutes; Docker's bridges (`docker0`, `br-…`) count as container
networks, not as the NAS.

Each minute's flows are counted per peer, port and protocol: connections (one per TCP
connection or UDP flow, counted when it starts) and bytes in both directions (counted when it
ends, so a long download lands in the minute it finished). They go into `lan_flows` and are
kept for `TCOP_RETENTION_DAYS` (30), like the internet traffic. Each LAN client is also kept in
`lan_devices` with when it was first seen and its reverse DNS name (from your router,
usually), for a year after it was last seen.

### Byte counts

The kernel counts bytes per connection only with `nf_conntrack_acct` on. Without it the
sensor still counts connections, and the LAN sensor health check and the LAN tab say bytes
are off. To turn it on in TrueNAS SCALE: **System → Advanced Settings → Sysctl → Add**,
variable `net.netfilter.nf_conntrack_acct`, value `1`, enabled. It applies at once and on
every boot. (From a shell, for this boot only: `sysctl -w net.netfilter.nf_conntrack_acct=1`.)

## Deploying it

The `sensor` service is already in `deploy/portainer-compose.yml`, with 0 replicas.

1. Make a long random token, on the NAS (System → Shell) or any machine:
   `openssl rand -hex 24`.
2. In the stack's environment variables in Portainer, add `TCOP_SENSOR_ENABLED=1` and
   `TCOP_SENSOR_TOKEN=<token>`, plus any of the settings below, and update the stack.
3. Within a couple of minutes **Status** shows the LAN sensor ok, and the Traffic page's
   **LAN** tab fills in. (With the token set but the sensor not running, the `sensor` health
   check warns, and after 30 minutes alerts, until it reports.)

To turn it off again, set `TCOP_SENSOR_ENABLED=0` (and clear the token to turn off its health
check) and update the stack; compose removes the container.

The sensor reaches the API from the host's own network at `TCOP_SENSOR_API_URL`
(`http://127.0.0.1:8020`, the API's published port). If you changed
`TCOP_API_PUBLISH_PORT`, change it to match. If the API can't be reached, the sensor keeps up to
200,000 flow buckets in memory and sends them with its next report; past that it drops new
ones and says how many in its health check.

| Variable | Purpose |
|---|---|
| `TCOP_SENSOR_ENABLED` | `1` runs the sensor, `0` (the default) leaves it out. |
| `TCOP_SENSOR_TOKEN` | Required: the API accepts the sensor's reports only with it. |
| `TCOP_SENSOR_API_URL` | Where it reaches the API (default `http://127.0.0.1:8020`). |
| `TCOP_SENSOR_SUBNETS` | Client networks that count as the LAN (default the private ranges: `10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7,fe80::/10`). Narrow it to your LAN, e.g. `192.0.2.0/24`, to leave out VPN or IoT networks. |
| `TCOP_SENSOR_OUTBOUND` | Also record the NAS's outbound connections (default `true`). |
| `TCOP_SENSOR_MEMORY_LIMIT` | Its memory limit (default `256m`). |

### Why it needs privileges

Reading conntrack events takes `CAP_NET_ADMIN` in the host's network namespace, so the
sensor has `network_mode: host` and that one capability. It runs as root inside the container
because Docker gives a non-root user no effective capabilities, and file capabilities don't
work with `no-new-privileges`, which stays on. Everything else is
locked down as for the other containers: every other capability dropped, a read-only filesystem, a
process and memory limit. It has no database access and no secret but its own token: it can
only POST counts to the API.

## The LAN tab

**Traffic → LAN** shows, for the last hour, 24 hours, 7 or 30 days:

- **By NAS port**: connections, bytes and distinct clients per port, with the container that
  publishes it.
- **By client**: each LAN device with its reverse DNS name, the ports it used, when the sensor
  first saw it, and its open finding, if any.
- **Outbound from the NAS**: remote addresses and ports, those on a malicious threat feed
  first.

Export CSV downloads the inbound flows (or the outbound ones) for the range, at most 100,000
rows. The Exposure page's LAN port table also gets a **Last LAN connection** column once the
sensor has seen one.

## Detection

LAN flows are scored every 5 minutes with the internet traffic, over the last 24 hours, with
the same [scores, verdicts and findings lifecycle](detection.md). There's no URL, user agent
or country on the LAN, so these rules work on connections alone:

| Rule | Looks for | Points |
|---|---|---|
| `lan_new_device` | A LAN client the sensor has never seen connects to the NAS (not during the sensor's first day, when everything is new) | 10 |
| `lan_port_scan` | One client touches `TCOP_LAN_PORT_SCAN_THRESHOLD` (15) or more different NAS ports within 10 minutes | 60; 100 at five times the threshold |
| `lan_brute_force` | One client opens `TCOP_LAN_BRUTE_FORCE_THRESHOLD` (30) or more connections to a login port (FTP, SSH, Telnet, SMB, rsync, MySQL, RDP, PostgreSQL, VNC) within 10 minutes | 60; 100 at five times the threshold |
| `lan_spike` | A NAS port gets `TCOP_SPIKE_FACTOR` (5) times its usual LAN connections or bytes for that hour of the day (at least 500 connections or 2 GB), against the same hour on the previous 7 days. Needs 3 days of history. A **port** finding (`tcp/445`) | 40 |
| `outbound_bad_ip` | The NAS or a container connected to an IP on a malicious threat feed | 60 for one feed, +40 per extra feed (100 at most) |

Findings for LAN devices (kind `lan`), NAS ports (`lan_port`) and outbound addresses
(`outbound`) alert like any other, and show on **Threats** with their connections and ports.
They never go on the [blocklist](blocklist.md): a LAN device can't be blocked at Cloudflare,
and an outbound address is the NAS's own doing.

To quiet a device that's supposed to be busy (a backup server hammering SMB, a monitoring
box that probes every port), put its IP on the [allowlist](blocklist.md#the-allowlist-always-wins)
or in `TCOP_ALLOW_IPS`: allowlisted peers are never scored, inbound or outbound. Weights work as
for the other rules (`TCOP_RULE_WEIGHTS=lan_new_device=0`).

A torrent client connects to many peers, some of which are on threat feeds; if that makes
`outbound_bad_ip` noisy, turn it down with `TCOP_RULE_WEIGHTS=outbound_bad_ip=0.5`, or stop
recording outbound connections with `TCOP_SENSOR_OUTBOUND=false`.

## Health

The `sensor` check on **Status** is:

- **off** without `TCOP_SENSOR_TOKEN`;
- a **warning** until the first report, or when flows were dropped;
- an **error** when no report has arrived for 5 minutes, or conntrack can't be read (usually a
  missing capability, or the sensor not on the host network);
- **ok** otherwise, with the last hour's LAN connections and clients, and whether byte counts
  are on.

The `/metrics` endpoint adds `tcop_lan_connections_1h{proto,port}` and
`tcop_sensor_report_age_seconds` ([metrics.md](metrics.md)).

## API

| Endpoint | What |
|---|---|
| `POST /sensor/report` | The sensor's report, with `Authorization: Bearer <TCOP_SENSOR_TOKEN>` |
| `GET /api/lan/summary?range=24h` | The LAN tab: ports, clients, outbound (`1h`, `24h`, `7d`, `30d`) |
| `GET /api/lan/export?range=24h&direction=in` | Flows as CSV (`in`, `out` or `all`) |
