"""Tunnels, their ingress rules, and the DNS records that point at them.

Each tunnel's ingress rules map a public hostname (and optional path) to a service on the
LAN (``http://192.168.1.10:8080``). A DNS record makes a hostname reach a tunnel: a proxied
CNAME to ``<tunnel id>.cfargotunnel.com``. Either without the other is worth knowing: DNS
with no ingress rule is stale, and a rule with no DNS can't be reached.
"""

import logging
from dataclasses import dataclass
from fnmatch import fnmatchcase

from tcop.cloudflare import Cloudflare, CloudflareError, Zone

log = logging.getLogger(__name__)

TUNNEL_SUFFIX = ".cfargotunnel.com"
# Tunnel statuses where it's serving traffic (degraded: some connectors are down).
UP = frozenset({"healthy", "degraded"})


@dataclass(frozen=True)
class TunnelInfo:
    id: str
    name: str
    status: str
    connections: int
    config_src: str  # cloudflare: managed in the dashboard; local: a config.yml on the host


@dataclass(frozen=True)
class IngressRule:
    hostname: str
    path: str  # "" when the rule has none
    service: str
    tunnel_id: str


@dataclass(frozen=True)
class TunnelRecord:
    hostname: str
    tunnel_id: str


def normalize(hostname: str) -> str:
    return hostname.strip().lower().rstrip(".")


def parse_tunnels(rows: list[dict]) -> list[TunnelInfo]:
    return [
        TunnelInfo(
            id=r["id"],
            name=r.get("name") or r["id"],
            status=r.get("status") or "inactive",
            connections=len(r.get("connections") or []),
            config_src=r.get("config_src") or "local",
        )
        for r in rows
        if not r.get("deleted_at")
    ]


def parse_ingress(tunnel_id: str, result: dict) -> list[IngressRule]:
    """The hostname rules of one tunnel's configuration (the catch-all has no hostname)."""
    ingress = ((result or {}).get("config") or {}).get("ingress") or []
    return [
        IngressRule(normalize(r["hostname"]), r.get("path") or "", r.get("service", ""), tunnel_id)
        for r in ingress
        if r.get("hostname")
    ]


def parse_tunnel_records(rows: list[dict]) -> list[TunnelRecord]:
    out = []
    for r in rows:
        content = normalize(r.get("content") or "")
        if r.get("type") == "CNAME" and content.endswith(TUNNEL_SUFFIX):
            out.append(TunnelRecord(normalize(r["name"]), content.removesuffix(TUNNEL_SUFFIX)))
    return out


def host_matches(pattern: str, hostname: str) -> bool:
    """Whether a rule or record for ``pattern`` (which may be ``*.example.com``) covers
    ``hostname``."""
    if pattern == hostname:
        return True
    return pattern.startswith("*.") and fnmatchcase(hostname, pattern)


async def fetch_tunnels(cf: Cloudflare, account_id: str, ids: list[str]) -> list[TunnelInfo]:
    rows = await cf.rest(f"/accounts/{account_id}/cfd_tunnel", {"is_deleted": "false"})
    tunnels = parse_tunnels(rows)
    if ids:
        wanted = set(ids)
        missing = wanted - {t.id for t in tunnels}
        if missing:
            log.warning("tunnels not visible to the token: %s", ", ".join(sorted(missing)))
        tunnels = [t for t in tunnels if t.id in wanted]
    return tunnels


async def fetch_ingress(cf: Cloudflare, account_id: str, tunnel: TunnelInfo) -> list[IngressRule]:
    """A dashboard-managed tunnel's rules. A locally managed one keeps them in a config file
    on the host, out of reach of the API: it has none here."""
    if tunnel.config_src != "cloudflare":
        return []
    result = await cf.rest_one(f"/accounts/{account_id}/cfd_tunnel/{tunnel.id}/configurations")
    return parse_ingress(tunnel.id, result)


async def fetch_tunnel_records(cf: Cloudflare, zones: list[Zone]) -> list[TunnelRecord] | None:
    """Every zone's CNAMEs to a tunnel, or None if DNS can't be read (the token lacks Zone DNS
    read)."""
    records: list[TunnelRecord] = []
    for zone in zones:
        try:
            rows = await cf.rest(f"/zones/{zone.id}/dns_records", {"type": "CNAME"})
        except CloudflareError as exc:
            log.warning("can't read DNS records of %s: %s", zone.name, exc)
            return None
        records.extend(parse_tunnel_records(rows))
    return records
