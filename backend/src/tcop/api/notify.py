"""Notifications: how they're set up, what was sent lately, and a test message."""

from datetime import datetime

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select

from tcop import state
from tcop.api.deps import DB
from tcop.config import get_settings
from tcop.db.models import Notification
from tcop.notify import DIGEST_STATE, Notifier, deliver

router = APIRouter(prefix="/api", tags=["notify"])


class NotificationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    kind: str
    title: str
    body: str
    ok: bool
    error: str | None
    created_at: datetime


class NotifyStatus(BaseModel):
    configured: bool
    services: int
    links: bool  # TCOP_PUBLIC_URL is set, so messages link back here
    min_verdict: str
    exposure: str
    max_per_hour: int
    digest: bool
    digest_hour: int
    digest_last: str | None
    recent: list[NotificationOut]


class TestResult(BaseModel):
    ok: bool
    error: str | None


@router.get("/notify", response_model=NotifyStatus)
def notify_status(db: DB) -> NotifyStatus:
    settings = get_settings()
    notifier = Notifier(settings)
    recent = db.scalars(select(Notification).order_by(Notification.id.desc()).limit(25))
    return NotifyStatus(
        configured=notifier.services > 0,
        services=notifier.services,
        links=bool(settings.public_url),
        min_verdict=settings.notify_min_verdict,
        exposure=settings.notify_exposure,
        max_per_hour=settings.notify_max_per_hour,
        digest=settings.notify_digest,
        digest_hour=settings.digest_hour,
        digest_last=(state.get(db, DIGEST_STATE) or {}).get("at"),
        recent=[NotificationOut.model_validate(n) for n in recent],
    )


@router.post("/notify/test", response_model=TestResult)
def notify_test(db: DB) -> TestResult:
    """Send a test message to every TCOP_APPRISE_URLS service, and say how it went."""
    notifier = Notifier(get_settings())
    if not notifier.services:
        raise HTTPException(409, "notifications are off: set TCOP_APPRISE_URLS")
    body = "If you can read this, Traffic Cop alerts will reach you here."
    link = notifier.link("")
    if link:
        body += f"\n\n{link}"
    ok = deliver(db, notifier, "test", "Traffic Cop: test notification", body, "info")
    last = db.scalar(select(Notification).order_by(Notification.id.desc()).limit(1))
    return TestResult(ok=ok, error=None if ok else last.error if last else "failed")
