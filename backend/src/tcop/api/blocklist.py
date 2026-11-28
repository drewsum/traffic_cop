"""The blocklist and allowlist, and the token-protected feed.

``GET /feed/blocklist.txt?token=...`` (or ``Authorization: Bearer ...``) is outside /api, so
it doesn't need the UI login: it takes TCOP_FEED_TOKEN instead, and doesn't exist without it.
"""

import hmac
import ipaddress
import logging
import re
from datetime import UTC, datetime, timedelta
from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import select

from tcop import state
from tcop.api.auth import FailedLogins
from tcop.api.deps import DB
from tcop.blocklist import lists, store
from tcop.blocklist.jobs import SYNC_STATE
from tcop.config import Settings, get_settings
from tcop.db.models import AllowEntry, BlockEntry

router = APIRouter(prefix="/api", tags=["blocklist"])
feed_router = APIRouter(tags=["blocklist"])


def _settings_allow(settings: Settings) -> list[lists.Network]:
    try:
        return store.settings_allow(settings.allow_ips)
    except ValueError:
        return []  # the blocklist health check reports it


class BlockOut(BaseModel):
    id: int
    network: str
    source: str
    reason: str
    finding_id: int | None
    created_at: datetime
    updated_at: datetime
    expires_at: datetime | None
    allowed: bool  # the allowlist overrides it (wholly or in part)


class SyncOut(BaseModel):
    enabled: bool
    at: datetime | None = None
    ok: bool | None = None
    error: str | None = None
    list_name: str | None = None
    items: int | None = None
    added: int | None = None
    removed: int | None = None
    dropped: int | None = None


class BlocklistOut(BaseModel):
    entries: list[BlockOut]
    published: int  # lines in the feed (after the allowlist)
    ttl_days: float
    feed_enabled: bool
    sync: SyncOut


class BlockIn(BaseModel):
    network: str = Field(max_length=64)
    reason: str = Field("", max_length=500)
    expires_days: float | None = Field(None, gt=0, description="blank: never expires")


def _out(b: BlockEntry, allow: list[lists.Network]) -> BlockOut:
    net = ipaddress.ip_network(b.network)
    return BlockOut(
        id=b.id,
        network=lists.label(net),
        source=b.source,
        reason=b.reason,
        finding_id=b.finding_id,
        created_at=b.created_at,
        updated_at=b.updated_at,
        expires_at=b.expires_at,
        allowed=lists.overlaps(net, allow),
    )


@router.get("/blocklist", response_model=BlocklistOut)
def get_blocklist(db: DB) -> BlocklistOut:
    settings = get_settings()
    now = datetime.now(UTC)
    nets = _settings_allow(settings)
    allow = [a.network for a in store.allowed(db, nets)]
    sync = state.get(db, SYNC_STATE) if settings.cf_block_list_id else None
    return BlocklistOut(
        entries=[_out(b, allow) for b in store.current(db, now)],
        published=len(store.effective(db, now, nets)),
        ttl_days=settings.block_ttl_days,
        feed_enabled=settings.feed_token is not None,
        sync=SyncOut(enabled=bool(settings.cf_block_list_id), **(sync or {})),
    )


def _network(value: str, blocking: bool) -> lists.Network:
    try:
        return lists.blockable(value) if blocking else lists.parse_network(value)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@router.post("/blocklist", response_model=BlockOut)
def add_block(body: BlockIn, db: DB) -> BlockOut:
    """Block an IP or range by hand. An automatic entry for it becomes manual."""
    net = _network(body.network, blocking=True)
    now = datetime.now(UTC)
    expires = now + timedelta(days=body.expires_days) if body.expires_days else None
    entry = db.scalar(select(BlockEntry).where(BlockEntry.network == str(net)))
    if entry is None:
        entry = BlockEntry(network=str(net), created_at=now, finding_id=None)
        db.add(entry)
    entry.source, entry.reason = store.MANUAL, body.reason.strip() or "Added by hand"
    entry.updated_at, entry.expires_at, entry.removed_at = now, expires, None
    db.commit()
    return _out(entry, [a.network for a in store.allowed(db, _settings_allow(get_settings()))])


@router.delete("/blocklist/{entry_id}", status_code=204)
def remove_block(entry_id: int, db: DB) -> None:
    """Unblock. An automatic entry stays off unless its IP scores again."""
    entry = db.get(BlockEntry, entry_id)
    if entry is None or entry.removed_at is not None:
        raise HTTPException(404, "no such entry")
    if entry.source == store.AUTO:
        entry.removed_at = datetime.now(UTC)
    else:
        db.delete(entry)
    db.commit()


class AllowOut(BaseModel):
    id: int | None  # None: from the settings, not removable here
    network: str
    source: Literal["list", "settings", "wan"]
    note: str


class AllowIn(BaseModel):
    network: str = Field(max_length=64)
    note: str = Field("", max_length=500)


def _allow_out(a: store.Allowed) -> AllowOut:
    return AllowOut(id=a.id, network=lists.label(a.network), source=a.source, note=a.note)


@router.get("/allowlist", response_model=list[AllowOut])
def get_allowlist(db: DB) -> list[AllowOut]:
    """Everything never blocked or scored, including TCOP_ALLOW_IPS and the WAN IP."""
    return [_allow_out(a) for a in store.allowed(db, _settings_allow(get_settings()))]


@router.post("/allowlist", response_model=AllowOut)
def add_allow(body: AllowIn, db: DB) -> AllowOut:
    net = _network(body.network, blocking=False)
    entry = db.scalar(select(AllowEntry).where(AllowEntry.network == str(net)))
    if entry is None:
        entry = AllowEntry(network=str(net), created_at=datetime.now(UTC))
        db.add(entry)
    entry.note = body.note.strip()
    db.commit()
    return _allow_out(store.Allowed(net, "list", entry.note, entry.id))


@router.delete("/allowlist/{entry_id}", status_code=204)
def remove_allow(entry_id: int, db: DB) -> None:
    entry = db.get(AllowEntry, entry_id)
    if entry is None:
        raise HTTPException(404, "no such entry")
    db.delete(entry)
    db.commit()


_feed_failures = FailedLogins()
_TOKEN_PARAM = re.compile(r"(token=)[^&\s]*", re.IGNORECASE)


class RedactToken(logging.Filter):
    """Keeps the feed token out of uvicorn's access log, which prints the query string."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple) and len(record.args) >= 3:
            args = list(record.args)
            if isinstance(args[2], str) and "token=" in args[2].lower():
                args[2] = _TOKEN_PARAM.sub(r"\1***", args[2])
                record.args = tuple(args)
        return True


def _token(request: Request) -> str:
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return request.query_params.get("token", "")


@feed_router.get("/feed/blocklist.txt", response_class=PlainTextResponse)
def feed(request: Request, db: DB) -> PlainTextResponse:
    """One IP or CIDR per line."""
    settings = get_settings()
    if settings.feed_token is None:
        raise HTTPException(404, "the feed is off (set TCOP_FEED_TOKEN)")
    client = request.client.host if request.client else "?"
    if _feed_failures.locked(client):
        raise HTTPException(429, "too many bad tokens; try again in a few minutes")
    expected = settings.feed_token.get_secret_value().encode()
    if not hmac.compare_digest(_token(request).encode(), expected):
        _feed_failures.record(client)
        raise HTTPException(401, "bad or missing token")
    entries = store.effective(db, datetime.now(UTC), _settings_allow(settings))
    body = "".join(f"{lists.label(e.network)}\n" for e in entries)
    return PlainTextResponse(body, headers={"Cache-Control": "no-store"})
