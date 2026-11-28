"""Daily cleanup: traffic older than TCOP_RETENTION_DAYS is deleted, in batches so no single
statement holds locks for long. (Findings and exposure history, kept for
TCOP_FINDING_RETENTION_DAYS, join this job when they exist.)"""

import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import text

from tcop import health
from tcop.config import Settings
from tcop.db import get_sessionmaker

log = logging.getLogger(__name__)

BATCH = 10_000
# Table -> its time column. Names are fixed here, never user input.
TRAFFIC_TABLES = {"requests": "minute", "security_events": "at"}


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
    cutoff = (now or datetime.now(UTC)) - timedelta(days=settings.retention_days)
    return {table: delete_before(table, col, cutoff) for table, col in TRAFFIC_TABLES.items()}


async def run(settings: Settings) -> None:
    """The watcher job."""
    deleted = purge(settings)
    log.info("retention: deleted %s", deleted)
    health.record(
        "retention",
        "ok",
        f"Deleted {sum(deleted.values())} rows older than {settings.retention_days} days.",
        details=deleted,
    )
