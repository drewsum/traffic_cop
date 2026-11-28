# Exposure

The Exposure page shows what can be reached from the internet, and what's listening on the
LAN without a tunnel in front of it.

## Tunnels and hostnames

Every 15 minutes the watcher lists the account's tunnels and reads each one's ingress rules,
the public hostnames and the LAN services they forward to. It also reads the zones' DNS
records and keeps the CNAMEs that point at `<tunnel id>.cfargotunnel.com`. That needs the
token's **Account → Cloudflare Tunnel: Read** and **Zone → DNS: Read** permissions
([cloudflare.md](cloudflare.md)).

| Seen | Meaning |
|---|---|
| Ingress rule and DNS record | Exposed: reachable from the internet |
| DNS record, no ingress rule | **Stale DNS**: left behind by a removed rule or a deleted tunnel. Delete the record |
| Ingress rule, no DNS record | Unreachable: the rule does nothing until a DNS record points at the tunnel |

`TCOP_CF_TUNNEL_IDS` limits the watch to some tunnels; blank watches them all. Tunnels
configured with a local `config.yml` (not in the dashboard) are listed, but their rules can't
be read through the API, so their hostnames aren't.

The `tunnels` health check warns when a tunnel isn't connected (`down` or `inactive`).

## Containers

The watcher matches each ingress service to the container behind it through a
[docker-socket-proxy](https://github.com/Tecnativa/docker-socket-proxy) sidecar. The proxy
allows listing containers and refuses every other call, so the app never has the Docker
socket itself. Both compose files run it and set `TCOP_DOCKER_URL`.

A service is matched:

1. by container name, compose service name or Docker network IP, when it names one
   (`http://immich-server:2283`), or
2. by the host port a running container publishes, when it points at the NAS itself
   (`http://192.168.1.10:32770`, `localhost`, `host.docker.internal`).

Set `TCOP_NAS_HOST` to the NAS's LAN address so a service on another machine isn't matched
to a container that happens to publish the same port. A stopped container publishes nothing,
so its hostname shows no container.

## LAN ports

Every port a running container publishes is listed, marked **tunneled** when an ingress rule
forwards to it and **LAN only** otherwise.

Docker can't see everything that listens on the NAS: the TrueNAS web UI, SSH, SMB, NFS, apps
on the host network. With `TCOP_NAS_HOST` set, the watcher runs a TCP connect scan of that
address once a day. It needs no privileges, makes about 32 connections at a time with a
1.5-second timeout, and covers about 100 common service ports
(`TCOP_LAN_SCAN_PORTS` replaces that list, for example `22,80,443,8000-8100`) plus every
published container port.

With the optional [LAN sensor](lan-traffic.md), the table also shows when each port last had
a connection from a LAN device, and the Traffic page's LAN tab shows who uses it.

## WAN

Everything is meant to come in through the tunnels, which connect outward, so **no port
should be open on the WAN address**. Every 6 hours the watcher finds the WAN IP
(`https://1.1.1.1/cdn-cgi/trace`) and asks [Shodan InternetDB](https://internetdb.shodan.io)
(free, no key) which ports and known CVEs its scanners have seen there. InternetDB refreshes
about weekly, so a change can take days to show up. `TCOP_WAN_CHECK=false` turns this off.
It's the only exposure check that leaves your network: it sends your WAN IP to Shodan.

## Cloudflare Access

Every exposed hostname is checked against your Cloudflare Access applications (every 15
minutes, with the inventory). The Exposure page's **Access** column says what's in front of it:

| Access | Meaning |
|---|---|
| Access login | An Access application covers it, and its policies name who may log in. |
| Access: anyone | An Allow policy includes *Everyone*: anyone who can complete a login gets in. With one-time PINs, that's any email address. |
| Access on a path | An application covers only some paths (`/admin`), the rest is public. |
| Access bypass | A Bypass (or Service Auth) policy for *Everyone*: public. |
| public | No application covers it. |

**Admin UIs.** Each hostname whose container, image, hostname or port says it's an admin
interface (Portainer, TrueNAS, Proxmox, Pi-hole, Home Assistant, Grafana, Sonarr, qBittorrent,
and about forty more, plus any `admin.` hostname) is tagged. One that is reachable without an
Access login is an `admin_exposed` event, alerted once, and keeps the `access` health check
in warning until it's behind Access or gone: its login page is all that stands between the
internet and whatever it administers. A known container decides by its image and name; the
hostname and port only count when there's no container.

To fix one: **Zero Trust → Access → Applications → Add an application → Self-hosted**, with
the hostname as the destination and an Allow policy naming your email addresses (not
*Everyone*).

Reading applications needs the token's **Access: Apps and Policies Read** permission
([cloudflare.md](cloudflare.md#the-api-token)). Without it, the column stays empty and the
`access` check says so.

## cloudflared

The Cloudflare API says whether a tunnel is up. Each connector's own metrics say how it's
doing, every minute: its connections to Cloudflare's edge (normally four), the edge data
centers, requests and errors per minute (errors are requests that couldn't reach the service
behind the tunnel), round-trip time and version. They show in the **cloudflared** card on the
Exposure page.

cloudflared serves the metrics only where you tell it to, and the watcher has to be able to
reach them. The stack creates a Docker network, `tcop_cloudflared`, that only the watcher is
on, for cloudflared containers to join.

**The TrueNAS Cloudflared app** (it can't publish ports): in **Apps → the app → Edit**,

1. under **Additional Environment Variables** add `TUNNEL_METRICS` = `0.0.0.0:2000` (the same
   for every connector: nothing is published on the host);
2. under **Networks** add `tcop_cloudflared` (update the Traffic Cop stack first, so the
   network exists);
3. save. TrueNAS keeps both through reboots and app updates.

With `TCOP_CLOUDFLARED_METRICS` blank, the watcher reads every running cloudflared container
on `tcop_cloudflared` at `http://<container name>:2000/metrics`, through the Docker proxy
(`TCOP_DOCKER_URL`). Connectors come and go with the containers.

Other ways:

- **Published port:** run cloudflared with `--metrics 0.0.0.0:2000` (or `TUNNEL_METRICS`) and
  publish the port on the host (another port per connector). Running cloudflared containers
  that publish a port are read at `http://<TCOP_NAS_HOST>:<port>/metrics`.
- **List them:**
  `TCOP_CLOUDFLARED_METRICS=media=http://192.0.2.10:2000/metrics,photos=http://192.0.2.10:2001/metrics`.

Alerts: a connector that worked and then fails two reads in a row (unreachable, or no
connections to Cloudflare) is a `connector_down` event, and `connector_up` when it's back. The
`cloudflared` health check is an error while one is down, and a warning when at least 5% of a
connector's requests (and at least 5) failed to reach the service in the last minute.

The metrics port has no login and shows request counts and versions, nothing more. On
`tcop_cloudflared` only the watcher and the other connectors can reach it; if you publish it
instead, publish it on the LAN only.

## Events

Every change is recorded as an exposure event, shown on the Exposure page. Each one is alerted
([notifications.md](notifications.md)).

| Event | Severity |
|---|---|
| `hostname_added`, `service_changed` | warning |
| `hostname_removed` | info |
| `tunnel_added`, `tunnel_removed`, `tunnel_up` | info |
| `tunnel_down` | warning |
| `dns_stale` | warning |
| `dns_missing` | info |
| `lan_port_opened` | warning |
| `lan_port_closed` | info |
| `wan_port_opened` | warning; **critical** when the port is also open on the NAS (probably a router port forward) |
| `wan_port_closed` | info |
| `admin_exposed` | warning (also on the first run) |
| `access_removed` | warning |
| `access_added` | info |
| `connector_down` | warning |
| `connector_up` | info |

The first inventory, the first container listing and the first LAN scan are a baseline:
everything is new then, so they record no "added" or "opened" events. Problems such as stale
DNS are still recorded. Events are kept for `TCOP_FINDING_RETENTION_DAYS` (365).
