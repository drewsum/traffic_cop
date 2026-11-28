"""Health checks: Cloudflare ingest, retention, backups and (later) tunnels, feeds, alerts."""

from datetime import datetime

from fastapi import APIRouter
from pydantic import BaseModel
from sqlalchemy import select

from tcop.api.deps import DB
from tcop.db.models import HealthCheck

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
