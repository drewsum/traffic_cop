"""Daily cleanup: traffic older than TCOP_RETENTION_DAYS is deleted, in batches so no single
statement holds locks for long. (Findings and exposure history, kept for
TCOP_FINDING_RETENTION_DAYS, are cleaned up here too.)"""

import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import text

from tcop import health
from tcop.config import Settings
from tcop.db import get_sessionmaker

log = logging.getLogger(__name__)

BATCH = 10_000
# Table -> its time column. Names are fixed here, never user input.
TRAFFIC_TABLES = {"requests": "minute", "security_events": "at", "lan_flows": "minute"}
HISTORY_TABLES = {
    "exposure_events": "at",
    "findings": "last_seen",
    "notifications": "created_at",
    "lan_devices": "last_seen",
}
# What's known about IPs not looked up for that long (looked up again if they come back).
_STALE_INTEL = text("""
    DELETE FROM ip_intel
    WHERE coalesce(geo_at, abuse_checked_at) < :cutoff
      AND (abuse_checked_at IS NULL OR abuse_checked_at < :cutoff)
""")


def delete_before(table: str, column: str, cutoff: datetime, batch: int = BATCH) -> int:
    """Delete rows older than ``cutoff``, ``batch`` at a time; returns how many."""
    total = 0
    stmt = text(
        f"DELETE FROM {table} WHERE id IN "
        f"(SELECT id FROM {table} WHERE {column} < :cutoff LIMIT :batch)"
    )
    while True:
        with get_sessionmaker()() as session, session.begin():
            deleted = session.execute(stmt, {"cutoff": cutoff, "batch": batch}).rowcount
        total += deleted
        if deleted < batch:
            return total


def purge(settings: Settings, now: datetime | None = None) -> dict[str, int]:
    now = now or datetime.now(UTC)
    cutoff = now - timedelta(days=settings.retention_days)
    deleted = {table: delete_before(table, col, cutoff) for table, col in TRAFFIC_TABLES.items()}
    history = now - timedelta(days=settings.finding_retention_days)
    deleted |= {table: delete_before(table, col, history) for table, col in HISTORY_TABLES.items()}
    with get_sessionmaker()() as session, session.begin():
        deleted["ip_intel"] = session.execute(_STALE_INTEL, {"cutoff": history}).rowcount
    return deleted


async def run(settings: Settings) -> None:
    """The watcher job."""
    deleted = purge(settings)
    log.info("retention: deleted %s", deleted)
    health.record(
        "retention",
        "ok",
        f"Deleted {sum(deleted.values())} old rows (traffic past {settings.retention_days} "
        f"days, history past {settings.finding_retention_days}).",
        details=deleted,
    )
