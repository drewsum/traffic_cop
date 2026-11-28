"""Health checks: Cloudflare ingest, retention, backups and (later) tunnels, feeds, alerts."""

from datetime import datetime

from fastapi import APIRouter
from pydantic import BaseModel
from sqlalchemy import select

from tcop.api.deps import DB
from tcop.db.models import HealthCheck, SyncCursor

router = APIRouter(prefix="/api", tags=["status"])


class CheckOut(BaseModel):
    name: str
    status: str
    message: str
    details: dict | None
    checked_at: datetime
    problem_since: datetime | None


@router.get("/status", response_model=list[CheckOut])
def status(db: DB) -> list[CheckOut]:
    rows = db.scalars(select(HealthCheck).order_by(HealthCheck.name))
    return [CheckOut.model_validate(r, from_attributes=True) for r in rows]


class CursorOut(BaseModel):
    zone_id: str
    dataset: str
    synced_until: datetime
    updated_at: datetime


@router.get("/status/cursors", response_model=list[CursorOut])
def cursors(db: DB) -> list[CursorOut]:
    """How far each zone's Cloudflare data has been pulled, and when it last moved."""
    rows = db.scalars(select(SyncCursor).order_by(SyncCursor.zone_id, SyncCursor.dataset))
    return [CursorOut.model_validate(r, from_attributes=True) for r in rows]
