"""The watcher's Cloudflare job: keep ``requests`` and ``security_events`` up to date.

Each zone and dataset has a cursor: everything before ``synced_until`` is stored. Each run
asks again from a little before the cursor (Cloudflare's analytics arrive a few minutes late)
up to the last whole minute, in chunks. A chunk is stored by deleting the zone's rows in that
window and inserting the fresh ones in one transaction, so asking for a window again always
leaves the same rows, never doubled ones.

On the first run (no cursor) it backfills TCOP_RETENTION_DAYS, a few days per run so the
watcher's other jobs keep running.
"""

import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from tcop import health
from tcop.cloudflare import AuthError, Cloudflare, CloudflareError, RateLimitedError, Zone
from tcop.config import Settings
from tcop.db import get_sessionmaker
from tcop.db.models import Request, SecurityEvent, SyncCursor
from tcop.ingest.cloudflare import (
    Window,
    fetch_requests,
    fetch_security_events,
    parse_request_groups,
    parse_security_events,
)

log = logging.getLogger(__name__)

# Asked again on every run, for late-arriving analytics.
OVERLAP = timedelta(minutes=15)
CHUNK = timedelta(hours=6)
# Backfill pace: this many chunks per run (6 days at a time).
MAX_CHUNKS_PER_RUN = 24
# Cloudflare keeps 31 days; the oldest hour is left alone so a query never starts past it.
CLOUDFLARE_KEEPS = timedelta(days=31) - timedelta(hours=1)
# No requests at all for this long is worth a warning (a broken token scope, a dead tunnel).
QUIET_WARNING = timedelta(hours=24)
INSERT_BATCH = 2000


def floor_minute(d: datetime) -> datetime:
    return d.astimezone(UTC).replace(second=0, microsecond=0)


def plan_windows(
    cursor: datetime | None,
    now: datetime,
    retention_days: int,
    max_chunks: int = MAX_CHUNKS_PER_RUN,
) -> list[Window]:
    """The windows to ask for this run, oldest first."""
    until = floor_minute(now)
    earliest = until - min(timedelta(days=retention_days), CLOUDFLARE_KEEPS)
    start = earliest if cursor is None else max(earliest, floor_minute(cursor) - OVERLAP)
    windows = []
    while start < until and len(windows) < max_chunks:
        end = min(start + CHUNK, until)
        windows.append(Window(start, end))
        start = end
    return windows


@dataclass
class Dataset:
    name: str
    model: type
    time_column: str
    fetch: Callable[[Cloudflare, str, Window], Awaitable[list[dict]]]
    parse: Callable[[list[dict], str], list[dict]]


DATASETS = [
    Dataset("http_requests", Request, "minute", fetch_requests, parse_request_groups),
    Dataset("security_events", SecurityEvent, "at", fetch_security_events, parse_security_events),
]


def get_cursor(session: Session, zone_id: str, dataset: str) -> datetime | None:
    return session.scalar(
        select(SyncCursor.synced_until).where(
            SyncCursor.zone_id == zone_id, SyncCursor.dataset == dataset
        )
    )


def store_window(
    session: Session, ds: Dataset, zone_id: str, window: Window, rows: list[dict]
) -> None:
    """Replace the zone's rows in ``window`` with ``rows`` and move the cursor, in the caller's
    transaction."""
    column = getattr(ds.model, ds.time_column)
    session.execute(
        delete(ds.model).where(
            ds.model.zone_id == zone_id, column >= window.since, column < window.until
        )
    )
    for i in range(0, len(rows), INSERT_BATCH):
        stmt = insert(ds.model).values(rows[i : i + INSERT_BATCH])
        # A security event re-filed by Cloudflare under a slightly different time could sit
        # just outside this window; its ray ID is already stored.
        session.execute(stmt.on_conflict_do_nothing())
    now = datetime.now(UTC)
    cursor = insert(SyncCursor).values(
        zone_id=zone_id, dataset=ds.name, synced_until=window.until, updated_at=now
    )
    session.execute(
        cursor.on_conflict_do_update(
            index_elements=["zone_id", "dataset"],
            set_={
                "synced_until": func.greatest(SyncCursor.synced_until, window.until),
                "updated_at": now,
            },
        )
    )


@dataclass
class ZoneResult:
    zone: Zone
    rows: dict[str, int] = field(default_factory=dict)
    windows: dict[str, int] = field(default_factory=dict)
    backfilling: bool = False


async def sync_zone(
    cf: Cloudflare, zone: Zone, settings: Settings, now: datetime | None = None
) -> ZoneResult:
    now = now or datetime.now(UTC)
    result = ZoneResult(zone)
    make_session = get_sessionmaker()
    for ds in DATASETS:
        with make_session() as session:
            cursor = get_cursor(session, zone.id, ds.name)
        windows = plan_windows(cursor, now, settings.retention_days)
        result.rows[ds.name] = result.windows[ds.name] = 0
        if windows and windows[-1].until < floor_minute(now):
            result.backfilling = True
        for window in windows:
            rows = ds.parse(await ds.fetch(cf, zone.id, window), zone.id)
            with make_session() as session, session.begin():
                store_window(session, ds, zone.id, window, rows)
            result.rows[ds.name] += len(rows)
            result.windows[ds.name] += 1
    return result


def _newest_request(session: Session) -> datetime | None:
    return session.scalar(select(func.max(Request.minute)))


async def run(settings: Settings, now: datetime | None = None) -> None:
    """The watcher job: sync every zone, then record the ``cloudflare`` health check."""
    if settings.cf_api_token is None:
        health.record("cloudflare", "disabled", "Set TCOP_CF_API_TOKEN to pull traffic.")
        return
    now = now or datetime.now(UTC)
    results: list[ZoneResult] = []
    try:
        async with Cloudflare(settings.cf_api_token.get_secret_value()) as cf:
            zones = await cf.zones(settings.cf_zone_id_list)
            if not zones:
                health.record(
                    "cloudflare", "error", "The API token can't see any of the zones to watch."
                )
                return
            for zone in zones:
                results.append(await sync_zone(cf, zone, settings, now))
    except AuthError as exc:
        health.record("cloudflare", "error", str(exc))
        return
    except RateLimitedError as exc:
        health.record("cloudflare", "warning", f"{exc}; trying again next poll.")
        return
    except CloudflareError as exc:
        log.warning("cloudflare sync failed: %s", exc)
        health.record("cloudflare", "warning", f"Pulling traffic failed: {exc}")
        return

    with get_sessionmaker()() as session:
        newest = _newest_request(session)
    details = {
        "zones": [
            {"name": r.zone.name, "plan": r.zone.plan, "rows": r.rows, "windows": r.windows}
            for r in results
        ],
        "newest_request": newest.astimezone(UTC).isoformat() if newest else None,
        "polled_at": now.isoformat(),
    }
    names = ", ".join(r.zone.name for r in results)
    if any(r.backfilling for r in results):
        health.record(
            "cloudflare",
            "ok",
            f"Backfilling the last {settings.retention_days} days ({names}).",
            details=details,
        )
    elif newest is None or now - newest > QUIET_WARNING:
        health.record(
            "cloudflare",
            "warning",
            f"No requests recorded in the last {QUIET_WARNING.total_seconds() / 3600:.0f} hours "
            f"({names}). Check the tunnels and the token's Analytics permission.",
            details=details,
        )
    else:
        health.record("cloudflare", "ok", f"Up to date ({names}).", details=details)
