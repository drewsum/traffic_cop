"""Findings: list and filter them, look at one with its traffic, acknowledge it."""

from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import func, select

from tcop.api.deps import DB
from tcop.db.models import Finding, Request
from tcop.detect.jobs import ACKED, OPEN

router = APIRouter(prefix="/api", tags=["findings"])


class FindingOut(BaseModel):
    id: int
    kind: str
    subject: str
    status: str
    verdict: str
    score: int
    summary: str  # the top rule's summary
    rules: list[str]
    opened_at: datetime
    acked_at: datetime | None
    alerted_at: datetime | None
    first_seen: datetime
    last_seen: datetime
    reopened: int


class FindingList(BaseModel):
    total: int
    items: list[FindingOut]


class RequestOut(BaseModel):
    minute: datetime
    ip: str
    country: str | None
    host: str
    method: str
    path: str
    status: int
    ua: str
    count: int


class FindingDetail(FindingOut):
    evidence: dict
    requests: list[RequestOut]  # the newest, for an IP finding (or for a spiking hostname)


def _out(f: Finding) -> dict:
    found = (f.evidence or {}).get("rules") or []
    return {
        "id": f.id,
        "kind": f.kind,
        "subject": f.subject,
        "status": f.status,
        "verdict": f.verdict,
        "score": f.score,
        "summary": found[0]["summary"] if found else "",
        "rules": [r["rule"] for r in found],
        "opened_at": f.opened_at,
        "acked_at": f.acked_at,
        "alerted_at": f.alerted_at,
        "first_seen": f.first_seen,
        "last_seen": f.last_seen,
        "reopened": f.reopened,
    }


@router.get("/findings", response_model=FindingList)
def list_findings(
    db: DB,
    status: Literal["open", "acknowledged"] | None = None,
    verdict: Literal["suspicious", "malicious"] | None = None,
    kind: Literal["ip", "host"] | None = None,
    q: str | None = Query(None, max_length=200, description="part of the IP or hostname"),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
) -> FindingList:
    """Newest activity first."""
    where = []
    if status:
        where.append(Finding.status == status)
    if verdict:
        where.append(Finding.verdict == verdict)
    if kind:
        where.append(Finding.kind == kind)
    if q:
        where.append(Finding.subject.contains(q.strip(), autoescape=True))
    total = db.scalar(select(func.count()).select_from(Finding).where(*where)) or 0
    rows = db.scalars(
        select(Finding)
        .where(*where)
        .order_by(Finding.last_seen.desc(), Finding.id.desc())
        .limit(limit)
        .offset(offset)
    )
    return FindingList(total=total, items=[FindingOut(**_out(f)) for f in rows])


def _get(db, finding_id: int) -> Finding:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(404, "no such finding")
    return finding


REQUESTS_SHOWN = 200


@router.get("/findings/{finding_id}", response_model=FindingDetail)
def finding_detail(finding_id: int, db: DB) -> FindingDetail:
    f = _get(db, finding_id)
    # LAN findings have no Cloudflare requests; their flows are on the Traffic page's LAN tab.
    match = {"ip": Request.ip == f.subject, "host": Request.host == f.subject}.get(f.kind)
    rows = (
        db.scalars(
            select(Request).where(match).order_by(Request.minute.desc()).limit(REQUESTS_SHOWN)
        )
        if match is not None
        else []
    )
    return FindingDetail(
        **_out(f),
        evidence=f.evidence,
        requests=[
            RequestOut(
                minute=r.minute,
                ip=str(r.ip),
                country=r.country,
                host=r.host,
                method=r.method,
                path=r.path,
                status=r.status,
                ua=r.ua,
                count=r.count,
            )
            for r in rows
        ],
    )


@router.post("/findings/{finding_id}/ack", response_model=FindingOut)
def acknowledge(finding_id: int, db: DB) -> FindingOut:
    """Acknowledge an open finding: it reopens only if new traffic scores again."""
    f = _get(db, finding_id)
    if f.status == OPEN:
        f.status, f.acked_at = ACKED, datetime.now(UTC)
        db.commit()
    return FindingOut(**_out(f))
