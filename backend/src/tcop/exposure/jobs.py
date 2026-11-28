"""The watcher's exposure jobs and their health checks.

- ``inventory`` (every 15 minutes): tunnels, ingress rules, DNS, containers. Health checks
  ``tunnels`` and ``docker``.
- ``wan`` (every 6 hours): ports the internet sees on the WAN IP. Health check ``wan``.
- ``lan_scan`` (daily): ports open on the NAS's LAN address. Health check ``lan_scan``.
"""

import logging
from dataclasses import asdict
from datetime import UTC, datetime

import httpx
from sqlalchemy import select

from tcop import health, state
from tcop.cloudflare import AuthError, Cloudflare, CloudflareError
from tcop.config import Settings
from tcop.db import get_sessionmaker
from tcop.db.models import Hostname, LanPort
from tcop.exposure import lan, wan
from tcop.exposure.cloudflare import (
    UP,
    fetch_ingress,
    fetch_tunnel_records,
    fetch_tunnels,
)
from tcop.exposure.docker import DockerError, fetch_containers
from tcop.exposure.store import (
    store_docker_ports,
    store_hostnames,
    store_scan,
    store_tunnels,
    store_wan,
    tunneled_ports,
)

log = logging.getLogger(__name__)

INVENTORY_SECONDS = 15 * 60
WAN_SECONDS = 6 * 3600
LAN_SCAN_SECONDS = 24 * 3600


def _baseline(session, name: str) -> bool:
    """True the first time an inventory runs; marks it done for next time."""
    first = state.get(session, f"baseline:{name}") is None
    if first:
        state.put(session, f"baseline:{name}", {"at": datetime.now(UTC).isoformat()})
    return first


async def _containers(settings: Settings, now: datetime):
    if not settings.docker_url:
        health.record("docker", "disabled", "Set TCOP_DOCKER_URL to map hostnames to containers.")
        return None
    try:
        containers = await fetch_containers(settings.docker_url)
    except DockerError as exc:
        health.record("docker", "error", str(exc))
        return None
    with get_sessionmaker()() as session, session.begin():
        store_docker_ports(session, containers, now, _baseline(session, "docker"))
    running = [c for c in containers if c.running]
    ports = {(p.port, p.proto) for c in running for p in c.ports}
    health.record(
        "docker",
        "ok",
        f"{len(running)} of {len(containers)} containers running, {len(ports)} published ports.",
    )
    return containers


async def run_inventory(settings: Settings, now: datetime | None = None) -> None:
    now = now or datetime.now(UTC)
    containers = await _containers(settings, now)

    if settings.cf_api_token is None or not settings.cf_account_id:
        health.record(
            "tunnels",
            "disabled",
            "Set TCOP_CF_API_TOKEN and TCOP_CF_ACCOUNT_ID to list tunnels.",
        )
        return
    try:
        async with Cloudflare(settings.cf_api_token.get_secret_value()) as cf:
            tunnels = await fetch_tunnels(cf, settings.cf_account_id, settings.cf_tunnel_id_list)
            rules = [r for t in tunnels for r in await fetch_ingress(cf, settings.cf_account_id, t)]
            zones = await cf.zones(settings.cf_zone_id_list)
            records = await fetch_tunnel_records(cf, zones)
    except AuthError as exc:
        health.record("tunnels", "error", f"{exc} (it needs Account Cloudflare Tunnel read).")
        return
    except CloudflareError as exc:
        log.warning("tunnel inventory failed: %s", exc)
        health.record("tunnels", "warning", f"Listing tunnels failed: {exc}")
        return

    if records is not None and settings.cf_tunnel_id_list:
        watched = {t.id for t in tunnels}
        records = [r for r in records if r.tunnel_id in watched]
    names = {t.id: t.name for t in tunnels}
    local = [t.id for t in tunnels if t.config_src != "cloudflare"]
    with get_sessionmaker()() as session, session.begin():
        baseline = _baseline(session, "tunnels")
        store_tunnels(session, tunnels, now, baseline)
        store_hostnames(
            session, rules, records, containers, settings.nas_host, now, baseline, names, local
        )

    problems = []
    down = [t.name for t in tunnels if t.status not in UP]
    if down:
        problems.append(f"Not connected: {', '.join(down)}.")
    if records is None:
        problems.append("Can't read DNS records (the token needs Zone DNS read).")
    if local:
        problems.append(
            f"{len(local)} tunnel(s) are configured locally, so their rules can't be read."
        )
    hostnames = len({r.hostname for r in rules})
    summary = f"{len(tunnels)} tunnels, {hostnames} hostnames."
    details = {"tunnels": [asdict(t) for t in tunnels]}
    if problems:
        health.record("tunnels", "warning", " ".join(problems), details=details)
    else:
        health.record("tunnels", "ok", f"All connected: {summary}", details=details)


async def run_wan(settings: Settings, now: datetime | None = None) -> None:
    if not settings.wan_check:
        health.record("wan", "disabled", "TCOP_WAN_CHECK is off.")
        return
    now = now or datetime.now(UTC)
    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            report = await wan.check(client)
    except wan.WanError as exc:
        health.record("wan", "warning", str(exc))
        return
    with get_sessionmaker()() as session, session.begin():
        store_wan(session, report, now)
        state.put(session, "wan", {**asdict(report), "checked_at": now.isoformat()})
    details = {"ip": report.ip, "ports": report.ports, "vulns": report.vulns}
    if report.ports:
        ports = ", ".join(map(str, report.ports))
        health.record(
            "wan", "warning", f"Open to the internet on the WAN IP: {ports}.", details=details
        )
    else:
        health.record("wan", "ok", "No open ports seen on the WAN IP.", details=details)


async def run_lan_scan(
    settings: Settings, now: datetime | None = None, connect: lan.Connect | None = None
) -> None:
    if not settings.nas_host:
        health.record("lan_scan", "disabled", "Set TCOP_NAS_HOST to scan the NAS's LAN ports.")
        return
    now = now or datetime.now(UTC)
    spec = settings.lan_scan_ports
    try:
        ports = set(lan.parse_ports(spec) if spec else lan.DEFAULT_PORTS)
    except ValueError as exc:
        health.record("lan_scan", "error", f"TCOP_LAN_SCAN_PORTS: {exc}")
        return
    # Plus every published container port, and every NAS port a tunnel forwards to.
    with get_sessionmaker()() as session:
        ports |= set(
            session.scalars(select(LanPort.port).where(LanPort.via_docker, LanPort.proto == "tcp"))
        )
        ports |= set(tunneled_ports(session.scalars(select(Hostname)), settings.nas_host))
    scanned = sorted(ports)
    found = await lan.scan(settings.nas_host, scanned, **({"connect": connect} if connect else {}))
    with get_sessionmaker()() as session, session.begin():
        store_scan(session, scanned, found, now, _baseline(session, "lan_scan"))
    health.record(
        "lan_scan",
        "ok",
        f"{len(found)} of {len(scanned)} scanned TCP ports open on {settings.nas_host}.",
        details={"open": sorted(found)},
    )
