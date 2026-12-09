"""The watcher's blocklist job, right after detection: add malicious IPs, drop expired
entries, and sync the Cloudflare list if one is set. Health checks ``blocklist`` and (with
TCOP_CF_BLOCK_LIST_ID) ``block_sync``; the last sync's outcome is in state ``block_sync``.
"""

import logging
from datetime import UTC, datetime, timedelta

from tcop import health, state
from tcop.blocklist import cfsync, store
from tcop.cloudflare import Cloudflare, CloudflareError
from tcop.config import Settings
from tcop.db import get_sessionmaker

log = logging.getLogger(__name__)

SYNC_STATE = "block_sync"


async def run(settings: Settings, now: datetime | None = None) -> None:
    now = now or datetime.now(UTC)
    try:
        allow = store.settings_allow(settings.allow_ips)
    except ValueError as exc:
        health.record("blocklist", "error", str(exc))
        return
    Session_ = get_sessionmaker()
    with Session_() as session, session.begin():
        counts = store.populate(
            session,
            now,
            timedelta(days=settings.block_ttl_days),
            settings.block_min_abuse_score,
        )
        expired = store.expire(session, now)
    with Session_() as session:
        entries = store.effective(session, now, allow)
    if counts or expired:
        log.info("blocklist: %s, %d expired", dict(counts), expired)
    auto = sum(e.source == store.AUTO for e in entries)
    health.record(
        "blocklist",
        "ok",
        f"{len(entries):,} entr{'y' if len(entries) == 1 else 'ies'} blocklisted "
        f"({auto:,} automatic, {len(entries) - auto:,} manual).",
        details={"entries": len(entries), "auto": auto, "expired": expired, **counts},
    )
    if settings.cf_block_list_id:
        await sync_cloudflare(settings, entries, now)


async def sync_cloudflare(settings: Settings, entries, now: datetime) -> None:
    result: dict = {"at": now.isoformat(), "list_id": settings.cf_block_list_id}
    if settings.cf_api_token is None or not settings.cf_account_id:
        message = "Set TCOP_CF_API_TOKEN and TCOP_CF_ACCOUNT_ID to sync the Cloudflare list."
        _record(result | {"ok": False, "error": message}, "error", message)
        return
    try:
        async with Cloudflare(settings.cf_api_token.get_secret_value()) as cf:
            lister = cfsync.ListSync(cf, settings.cf_account_id, settings.cf_block_list_id)
            info, plan = await cfsync.sync(lister, entries, settings.cf_block_list_max)
    except CloudflareError as exc:
        message = f"{exc} (the token needs Account Filter Lists edit)."
        _record(result | {"ok": False, "error": str(exc)}, "error", message)
        return
    in_list = plan.kept + len(plan.add)
    result |= {
        "ok": True,
        "list_name": info.get("name"),
        "items": in_list,
        "added": len(plan.add),
        "removed": len(plan.remove),
        "dropped": plan.dropped,
    }
    if plan.add or plan.remove:
        log.info("Cloudflare list: +%d -%d", len(plan.add), len(plan.remove))
    name = info.get("name") or settings.cf_block_list_id
    message = f"Cloudflare list {name} holds {in_list:,} blocklist entries"
    if plan.dropped:
        message += (
            f"; {plan.dropped:,} left out to stay within TCOP_CF_BLOCK_LIST_MAX "
            f"({settings.cf_block_list_max:,})."
        )
        _record(result, "warning", message)
    else:
        _record(result, "ok", message + ".")


def _record(result: dict, status: str, message: str) -> None:
    with get_sessionmaker()() as session, session.begin():
        state.put(session, SYNC_STATE, result)
    health.record("block_sync", status, message, details=result)
