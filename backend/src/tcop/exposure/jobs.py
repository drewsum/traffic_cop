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
from tcop.exposure import access, cloudflared, lan, wan
from tcop.exposure.cloudflare import (
    UP,
    fetch_ingress,
    fetch_tunnel_records,
    fetch_tunnels,
)
from tcop.exposure.docker import DockerError, fetch_containers
from tcop.exposure.store import (
    add_event,
    store_access,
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
CLOUDFLARED_SECONDS = 60
CLOUDFLARED_STATE = "cloudflared"
# Scrapes in a row a connector must fail before it counts as down (one miss is a blip).
DOWN_AFTER = 2
# Origin errors worth a warning: this share of requests in the last interval, and at least
# ERROR_MIN of them.
ERROR_SHARE, ERROR_MIN = 0.05, 5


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
            apps = await access.fetch_apps(cf, settings.cf_account_id)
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
        session.flush()
        flagged = store_access(session, apps, settings.nas_host, now)
        protected = sum(
            1
            for h in session.scalars(select(Hostname).where(Hostname.active, Hostname.in_ingress))
            if h.access in (access.LOGIN, access.EVERYONE)
        )
    _access_health(apps, flagged, protected, len({(r.hostname, r.path) for r in rules}))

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


def _access_health(apps, flagged, protected: int, total: int) -> None:
    if apps is None:
        health.record(
            "access",
            "disabled",
            "Can't read Cloudflare Access applications; give the token Access: Apps and "
            "Policies Read to see which hostnames ask for a login.",
        )
        return
    details = {
        "flagged": [
            {"hostname": h.hostname + h.path, "admin_ui": h.admin_ui, "access": h.access}
            for h in flagged
        ]
    }
    summary = f"{protected} of {total} hostnames are behind an Access login."
    if flagged:
        names = ", ".join(f"{h.hostname}{h.path} ({h.admin_ui})" for h in flagged)
        health.record(
            "access",
            "warning",
            f"Admin UIs open to the internet: {names}. {summary}",
            details=details,
        )
    else:
        health.record(
            "access", "ok", f"No admin UI is open to the internet. {summary}", details=details
        )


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


# The Docker network the stack creates for cloudflared's metrics (deploy/portainer-compose.yml):
# a cloudflared container on it, with TUNNEL_METRICS=0.0.0.0:2000, is read by name.
CLOUDFLARED_NETWORK = "tcop_cloudflared"
CLOUDFLARED_METRICS_PORT = 2000


async def _network_targets(docker_url: str | None) -> list[tuple[str, str]]:
    """Running cloudflared containers on the tcop_cloudflared network."""
    if not docker_url:
        return []
    try:
        containers = await fetch_containers(docker_url)
    except DockerError as exc:
        log.debug("cloudflared discovery: %s", exc)
        return []
    return [
        (c.name, f"http://{c.name}:{CLOUDFLARED_METRICS_PORT}/metrics")
        for c in sorted(containers, key=lambda c: c.name)
        if c.running and "cloudflared" in c.image and CLOUDFLARED_NETWORK in c.networks
    ]


def _auto_targets(session, nas_host: str | None) -> list[tuple[str, str]]:
    """Running cloudflared containers' published TCP ports on the NAS: the metrics port, when
    cloudflared runs with --metrics 0.0.0.0:<port> and publishes it."""
    if not nas_host:
        return []
    rows = session.scalars(
        select(LanPort).where(LanPort.via_docker, LanPort.open, LanPort.proto == "tcp")
    )
    return [
        (r.container_name or f"port {r.port}", f"http://{nas_host}:{r.port}/metrics")
        for r in rows
        if "cloudflared" in (r.container_image or "")
    ]


def _rates(snap: cloudflared.Snapshot, prev: dict | None, seconds: float | None) -> dict:
    """Requests and errors per minute since the last scrape (None after a restart or the
    first time)."""
    out = {"req_per_min": None, "err_per_min": None}
    if not (prev and seconds and snap.ok and prev.get("ok")):
        return out
    for key, total in (("req_per_min", "requests"), ("err_per_min", "errors")):
        now_v, then_v = getattr(snap, total), prev.get(total)
        if now_v is not None and then_v is not None and now_v >= then_v:
            out[key] = round((now_v - then_v) * 60 / seconds, 1)
    return out


async def run_cloudflared(
    settings: Settings, now: datetime | None = None, client: httpx.AsyncClient | None = None
) -> None:
    now = now or datetime.now(UTC)
    try:
        explicit = cloudflared.parse_targets(settings.cloudflared_metrics)
    except ValueError as exc:
        health.record("cloudflared", "error", f"TCOP_CLOUDFLARED_METRICS: {exc}")
        return
    found = [] if explicit else await _network_targets(settings.docker_url)
    with get_sessionmaker()() as session:
        published = [] if explicit else _auto_targets(session, settings.nas_host)
        prev_state = state.get(session, CLOUDFLARED_STATE) or {}
    names = {name for name, _ in found}
    targets = explicit or found + [t for t in published if t[0] not in names]
    if not targets:
        health.record(
            "cloudflared",
            "disabled",
            "No cloudflared metrics to read: give each cloudflared TUNNEL_METRICS=0.0.0.0:2000 "
            "and the tcop_cloudflared network, or set TCOP_CLOUDFLARED_METRICS "
            "(docs/exposure.md#cloudflared).",
        )
        return

    own = client is None
    client = client or httpx.AsyncClient(timeout=5.0)
    try:
        snaps = [await cloudflared.scrape(client, name, url) for name, url in targets]
    finally:
        if own:
            await client.aclose()
    if not explicit:
        # A guessed port that answers but isn't cloudflared's metrics: not a connector.
        snaps = [s for s in snaps if s.ok or "not cloudflared" not in (s.error or "")]

    previous = {c["name"]: c for c in prev_state.get("connectors", [])}
    then = prev_state.get("checked_at")
    seconds = (now - datetime.fromisoformat(then)).total_seconds() if then else None
    connectors = []
    with get_sessionmaker()() as session, session.begin():
        for snap in snaps:
            prev = previous.get(snap.name) or {}
            fails = 0 if snap.up else prev.get("fails", 0) + 1
            seen_ok = prev.get("seen_ok", False) or snap.up
            why = snap.error or "no connections to Cloudflare"
            if fails == DOWN_AFTER and seen_ok:
                add_event(
                    session, now, "connector_down", "warning", snap.name,
                    f"cloudflared {snap.name} is down ({why}): its tunnel's hostnames may be "
                    "unreachable.",
                )  # fmt: skip
            elif snap.up and prev.get("fails", 0) >= DOWN_AFTER and prev.get("seen_ok"):
                add_event(
                    session, now, "connector_up", "info", snap.name,
                    f"cloudflared {snap.name} is connected again.",
                )  # fmt: skip
            connectors.append(
                {**asdict(snap), **_rates(snap, prev, seconds), "up": snap.up, "fails": fails,
                 "seen_ok": seen_ok}
            )  # fmt: skip
        state.put(
            session, CLOUDFLARED_STATE, {"checked_at": now.isoformat(), "connectors": connectors}
        )

    down = [c for c in connectors if not c["up"]]
    noisy = [
        c
        for c in connectors
        if c["err_per_min"]
        and c["req_per_min"]
        and c["err_per_min"] * seconds / 60 >= ERROR_MIN  # type: ignore[operator]
        and c["err_per_min"] >= ERROR_SHARE * c["req_per_min"]
    ]
    details = {"connectors": connectors}
    if down:
        text = "; ".join(
            f"{c['name']}: {c['error'] or 'no connections to Cloudflare'}" for c in down
        )
        health.record("cloudflared", "error", f"Down: {text}.", details=details)
    elif noisy:
        text = ", ".join(f"{c['name']} ({c['err_per_min']:g}/min)" for c in noisy)
        health.record(
            "cloudflared",
            "warning",
            f"Errors reaching the origin service: {text}.",
            details=details,
        )
    else:
        conns = sum(c["connections"] for c in connectors)
        health.record(
            "cloudflared",
            "ok",
            f"{len(connectors)} connector(s) up, {conns} connections to Cloudflare.",
            details=details,
        )
