"""The watcher's ``sensor`` job: the LAN sensor's health check, from its last report, and
reverse DNS names for the LAN clients it has seen."""

import asyncio
import logging
import socket
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, or_, select

from tcop import health, state
from tcop.config import Settings
from tcop.db import get_sessionmaker
from tcop.db.models import LanDevice, LanFlow
from tcop.lan.store import STATE

log = logging.getLogger(__name__)

SENSOR_SECONDS = 60
STALE = timedelta(minutes=5)  # the sensor reports every minute
QUIET = timedelta(minutes=10)  # running this long without one event: something's wrong
NAME_TTL = timedelta(days=1)
NAMES_PER_RUN = 50
NAME_TIMEOUT = 2.0


def sensor_health(report: dict | None, now: datetime, recent: tuple[int, int]) -> tuple:
    """(status, message) from the sensor's last report and the last hour's (connections,
    clients)."""
    if report is None:
        return "warning", "Waiting for the sensor's first report (docs/lan-traffic.md)."
    last = datetime.fromisoformat(report["last_report"])
    if now - last > STALE:
        return "error", f"No report from the sensor since {last:%Y-%m-%d %H:%M} UTC."
    if report.get("error"):
        return "error", f"The sensor can't read connections: {report['error']}"
    started = datetime.fromisoformat(report["started_at"])
    if not report.get("events") and now - started > QUIET:
        return "warning", "The sensor has seen no connection events since it started."
    connections, clients = recent
    parts = [f"{connections:,} LAN connections from {clients:,} clients in the last hour."]
    if report.get("accounting") is False:
        parts.append(
            "Byte counts are off: set net.netfilter.nf_conntrack_acct=1 (docs/lan-traffic.md)."
        )
    if report.get("dropped"):
        parts.append(f"{report['dropped']:,} flows were dropped while the API was unreachable.")
        return "warning", " ".join(parts)
    return "ok", " ".join(parts)


async def _name(ip: str) -> str | None:
    try:
        host, _, _ = await asyncio.wait_for(
            asyncio.to_thread(socket.gethostbyaddr, ip), NAME_TIMEOUT
        )
    except (OSError, TimeoutError):
        return None
    return host.rstrip(".") or None


async def refresh_names(now: datetime) -> int:
    """Reverse DNS for LAN clients not looked up in the last day."""
    with get_sessionmaker()() as session:
        due = session.scalars(
            select(LanDevice.ip)
            .where(
                or_(LanDevice.name_checked_at.is_(None), LanDevice.name_checked_at < now - NAME_TTL)
            )
            .order_by(LanDevice.last_seen.desc())
            .limit(NAMES_PER_RUN)
        ).all()
    if not due:
        return 0
    names = await asyncio.gather(*(_name(ip) for ip in due))
    with get_sessionmaker()() as session, session.begin():
        for ip, name in zip(due, names, strict=True):
            device = session.scalar(select(LanDevice).where(LanDevice.ip == ip))
            if device is not None:
                device.name, device.name_checked_at = name, now
    return len(due)


async def run_sensor(settings: Settings, now: datetime | None = None) -> None:
    now = now or datetime.now(UTC)
    if settings.sensor_token is None:
        health.record(
            "sensor",
            "disabled",
            "The LAN sensor is off: set TCOP_SENSOR_ENABLED=1 and TCOP_SENSOR_TOKEN in the stack "
            "(docs/lan-traffic.md).",
        )
        return
    with get_sessionmaker()() as session:
        report = state.get(session, STATE)
        recent = session.execute(
            select(
                func.coalesce(func.sum(LanFlow.connections), 0),
                func.count(func.distinct(LanFlow.peer)),
            ).where(LanFlow.direction == "in", LanFlow.minute >= now - timedelta(hours=1))
        ).one()
    status, message = sensor_health(report, now, (int(recent[0]), int(recent[1])))
    details = None
    if report is not None:
        details = {
            k: report.get(k)
            for k in ("version", "accounting", "events", "dropped", "nas_addresses", "last_report")
        }
    health.record("sensor", status, message, details=details)
    if report is not None:
        try:
            await refresh_names(now)
        except Exception:
            log.exception("reverse DNS for LAN clients failed")
