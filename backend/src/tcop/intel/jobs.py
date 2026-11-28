"""The watcher's threat intel jobs and their health checks.

- ``geoip`` (every 5 minutes): keeps the GeoIP databases current and fills in each new
  visitor's network (and country, when Cloudflare had none). Health check ``geoip``.
- ``feeds`` (hourly): downloads each threat feed that's a day old, or retries one that
  failed an hour ago. Health check ``feeds``.
- ``abuseipdb`` (every 10 minutes): looks up the worst-looking IPs, within the daily
  budget. Health check ``abuseipdb``.
"""

import asyncio
import logging
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from tcop import health, state
from tcop.config import Settings
from tcop.db import get_sessionmaker
from tcop.db.models import Feed, IpIntel
from tcop.intel import abuseipdb, feeds, geoip

log = logging.getLogger(__name__)

GEOIP_SECONDS = 300
FEEDS_SECONDS = 3600
ABUSEIPDB_SECONDS = 600

USER_AGENT = {"User-Agent": "traffic-cop (+https://github.com/drewsum/traffic_cop)"}

# --- feeds ------------------------------------------------------------------------------

FEED_REFRESH = timedelta(hours=24)
FEED_RETRY = timedelta(hours=1)


def _feed_due(row: Feed | None, feed: feeds.FeedDef, now: datetime) -> bool:
    if row is None or row.urls != list(feed.urls) or row.kind != feed.kind:
        return True
    return now - row.attempted_at >= (FEED_RETRY if row.error else FEED_REFRESH)


async def run_feeds(settings: Settings, now: datetime | None = None) -> None:
    now = now or datetime.now(UTC)
    try:
        wanted = feeds.configured(settings.intel_feeds, settings.intel_extra_feeds)
    except ValueError as exc:
        health.record("feeds", "error", str(exc))
        return
    Session_ = get_sessionmaker()
    with Session_() as session, session.begin():
        gone = feeds.drop_unconfigured(session, [f.name for f in wanted])
        rows = {r.name: r for r in session.scalars(select(Feed))}
    if gone:
        log.info("feeds: removed %s", ", ".join(gone))
    if not wanted:
        health.record("feeds", "disabled", "TCOP_INTEL_FEEDS is none: no threat feeds.")
        return

    due = [f for f in wanted if _feed_due(rows.get(f.name), f, now)]
    if due:
        async with httpx.AsyncClient(
            timeout=60, follow_redirects=True, headers=USER_AGENT
        ) as client:
            for feed in due:
                try:
                    nets = await feeds.download(client, feed)
                except feeds.FeedError as exc:
                    log.warning("feed %s: %s", feed.name, exc)
                    with Session_() as session, session.begin():
                        feeds.record_failure(session, feed, now, str(exc))
                    continue
                with Session_() as session, session.begin():
                    feeds.store(session, feed, nets, now)
                log.info("feed %s: %d networks", feed.name, len(nets))

    with Session_() as session:
        rows = list(session.scalars(select(Feed).order_by(Feed.name)))
    total = sum(r.entries for r in rows)
    details = {r.name: r.entries for r in rows}
    failed = [r for r in rows if r.error]
    if failed:
        parts = [f"{r.name} ({_kept(r)}: {r.error})" for r in failed]
        health.record(
            "feeds",
            "warning",
            f"{total:,} networks on {len(rows)} feeds. Download failed for " + "; ".join(parts),
            details=details,
        )
    else:
        health.record("feeds", "ok", f"{total:,} networks on {len(rows)} feeds.", details=details)


def _kept(row: Feed) -> str:
    return f"keeping the list from {row.ok_at.date().isoformat()}" if row.ok_at else "no list yet"


# --- GeoIP ------------------------------------------------------------------------------

GEOIP_RETRY = timedelta(hours=1)
GEOIP_STATE = "geoip"
BATCH = 5000

# The open databases and the meta they were opened for; reopened after an update.
_open: tuple[geoip.Meta, geoip.GeoDb] | None = None

_DUE_IPS = text("""
    SELECT DISTINCT r.ip FROM requests r
    LEFT JOIN ip_intel i ON i.ip = r.ip
    WHERE r.asn IS NULL AND (i.geo_at IS NULL OR i.geo_at < :loaded_at)
    LIMIT :limit
""")

# Each request takes its IP's network, and its country when Cloudflare gave none.
_FILL = text("""
    UPDATE requests r
    SET asn = i.asn, asn_org = i.asn_org,
        country = CASE WHEN r.country IS NULL OR r.country = 'XX'
                       THEN coalesce(i.country, r.country) ELSE r.country END
    FROM ip_intel i
    WHERE r.asn IS NULL AND i.ip = r.ip AND i.asn IS NOT NULL
""")


def enrich(session: Session, lookup, loaded_at: datetime, now: datetime) -> tuple[int, int]:
    """Look up every IP with requests still missing a network, unless it was looked up in
    the current databases, then fill those requests in. ``lookup`` maps an IP to a
    geoip.IpGeo. Commits. Returns (IPs looked up, requests filled)."""
    looked_up = 0
    while True:
        ips = session.scalars(_DUE_IPS, {"loaded_at": loaded_at, "limit": BATCH}).all()
        if not ips:
            break
        rows = [{"ip": str(ip), **asdict(lookup(str(ip))), "geo_at": now} for ip in ips]
        stmt = insert(IpIntel).values(rows)
        session.execute(
            stmt.on_conflict_do_update(
                index_elements=["ip"],
                set_={c: stmt.excluded[c] for c in ("country", "asn", "asn_org", "geo_at")},
            )
        )
        session.commit()
        looked_up += len(rows)
        if len(rows) < BATCH:
            break
    filled = session.execute(_FILL).rowcount
    session.commit()
    return looked_up, filled


def _refresh(settings: Settings, directory: Path, now: datetime, last: dict) -> tuple:
    """Download the databases if they're due and it's time to try. Returns (what's
    installed afterwards, the download error or None, whether a download was tried)."""
    key = settings.maxmind_license_key
    key = key.get_secret_value() if key else None
    meta = geoip.read_meta(directory)
    refresh_after = timedelta(days=settings.geoip_refresh_days)
    if not geoip.is_due(meta, bool(key), now, refresh_after):
        return meta, None, False
    attempted = last.get("attempted_at")
    if attempted and now - datetime.fromisoformat(attempted) < GEOIP_RETRY:
        return meta, last.get("error"), False
    # Fall back to DB-IP only when there's nothing at all: stale data beats none, and
    # MaxMind is tried again in an hour.
    sources = [geoip.MAXMIND] if key else [geoip.DBIP]
    if key and meta is None:
        sources.append(geoip.DBIP)
    errors = []
    for source in sources:
        name = geoip.SOURCE_NAMES[source]
        try:
            fresh = geoip.download(directory, source, now, key=key, installed=meta)
        except (OSError, ValueError) as exc:  # URLError and timeouts are OSErrors
            errors.append(f"{name}: {exc}")
            log.warning("geoip: %s download failed: %s", name, exc)
            continue
        if fresh is not None:
            log.info("geoip: installed %s %s", name, fresh.version)
            meta = fresh
        break
    return meta, "; ".join(errors) or None, True


async def run_geoip(settings: Settings, now: datetime | None = None) -> None:
    global _open
    now = now or datetime.now(UTC)
    directory = Path(settings.geoip_dir)
    Session_ = get_sessionmaker()
    with Session_() as session:
        last = state.get(session, GEOIP_STATE) or {}
    meta, error, tried = await asyncio.to_thread(_refresh, settings, directory, now, last)
    if tried:
        with Session_() as session, session.begin():
            state.put(session, GEOIP_STATE, {"attempted_at": now.isoformat(), "error": error})

    if meta is not None and (_open is None or _open[0] != meta):
        if _open is not None:
            _open[1].close()
        _open = (meta, geoip.GeoDb(directory))

    if meta is None or _open is None:
        health.record(
            "geoip",
            "warning",
            "No GeoIP database yet, so visitors have no network (ASN). Download failed: "
            f"{error or 'not tried yet'}",
        )
        return
    with Session_() as session:
        looked_up, filled = enrich(session, _open[1].lookup, meta.downloaded_at, now)
    if looked_up or filled:
        log.info("geoip: looked up %d IPs, filled in %d requests", looked_up, filled)

    name = geoip.SOURCE_NAMES[meta.source]
    details = {"source": meta.source, "version": meta.version}
    if error:
        health.record(
            "geoip",
            "warning",
            f"Using {name} {meta.version}; updating it failed ({error}). Check "
            "TCOP_MAXMIND_LICENSE_KEY if MaxMind is failing.",
            details=details,
        )
    else:
        health.record(
            "geoip", "ok", f"Looking up networks with {name} {meta.version}.", details=details
        )


# --- AbuseIPDB --------------------------------------------------------------------------

ABUSEIPDB_PER_RUN = 100


async def run_abuseipdb(settings: Settings, now: datetime | None = None) -> None:
    now = now or datetime.now(UTC)
    if settings.abuseipdb_api_key is None:
        health.record(
            "abuseipdb", "disabled", "Set TCOP_ABUSEIPDB_API_KEY to look up suspicious IPs."
        )
        return
    key = settings.abuseipdb_api_key.get_secret_value()
    limit = settings.abuseipdb_daily_limit
    Session_ = get_sessionmaker()
    with Session_() as session:
        budget = abuseipdb.load_budget(session, now)
        ips = abuseipdb.candidates(session, now, min(budget.left(limit, now), ABUSEIPDB_PER_RUN))

    problem = None
    if ips:
        async with httpx.AsyncClient(timeout=20, headers=USER_AGENT) as client:
            for ip in ips:
                try:
                    values, pause = await abuseipdb.check(client, key, ip, now)
                except abuseipdb.AuthError as exc:
                    health.record("abuseipdb", "error", str(exc))
                    return
                except abuseipdb.RateLimited as exc:
                    budget.paused_until = exc.until
                    problem = f"AbuseIPDB is rate limiting this key: paused until {_hm(exc.until)}."
                    break
                except abuseipdb.AbuseIpdbError as exc:
                    problem = f"Lookup failed: {exc}"
                    break
                budget.used += 1
                if pause is not None:
                    budget.paused_until = pause
                with Session_() as session, session.begin():
                    abuseipdb.store(session, ip, values, now)
                    abuseipdb.save_budget(session, budget)
                if pause is not None:
                    break
    with Session_() as session, session.begin():
        abuseipdb.save_budget(session, budget)

    details = {"used": budget.used, "limit": limit, "looked_up": len(ips)}
    if problem:
        health.record("abuseipdb", "warning", problem, details=details)
        return
    message = f"{budget.used:,} of {limit:,} lookups used today."
    if budget.paused_until is not None:
        message += f" AbuseIPDB's quota for this key is used up until {_hm(budget.paused_until)}."
    elif budget.used >= limit:
        message += " More tomorrow (UTC)."
    health.record("abuseipdb", "ok", message, details=details)


def _hm(at: datetime) -> str:
    return at.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
