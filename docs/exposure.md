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

## WAN

Everything is meant to come in through the tunnels, which connect outward, so **no port
should be open on the WAN address**. Every 6 hours the watcher finds the WAN IP
(`https://1.1.1.1/cdn-cgi/trace`) and asks [Shodan InternetDB](https://internetdb.shodan.io)
(free, no key) which ports and known CVEs its scanners have seen there. InternetDB refreshes
about weekly, so a change can take days to show up. `TCOP_WAN_CHECK=false` turns this off.
It's the only exposure check that leaves your network: it sends your WAN IP to Shodan.

## Events

Every change is recorded as an exposure event, shown on the Exposure page. Alerts are sent for
them from M7 on.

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

The first inventory, the first container listing and the first LAN scan are a baseline:
everything is new then, so they record no "added" or "opened" events. Problems such as stale
DNS are still recorded. Events are kept for `TCOP_FINDING_RETENTION_DAYS` (365).
