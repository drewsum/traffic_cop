"""Threat intel: the feeds and the AbuseIPDB budget, and everything known about one IP."""

import ipaddress
from datetime import UTC, datetime

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from sqlalchemy import func, select

from tcop.api.deps import DB
from tcop.config import get_settings
from tcop.db.models import Feed, IpIntel, Request, SecurityEvent
from tcop.intel import abuseipdb, feeds

router = APIRouter(prefix="/api", tags=["intel"])


class FeedOut(BaseModel):
    name: str
    kind: str
    entries: int
    attempted_at: datetime
    ok_at: datetime | None
    error: str | None


class AbuseIpdbOut(BaseModel):
    enabled: bool
    used_today: int
    daily_limit: int
    paused_until: datetime | None


class IntelOut(BaseModel):
    feeds: list[FeedOut]
    abuseipdb: AbuseIpdbOut
    ips_known: int


@router.get("/intel", response_model=IntelOut)
def intel(db: DB) -> IntelOut:
    settings = get_settings()
    budget = abuseipdb.load_budget(db, datetime.now(UTC))
    return IntelOut(
        feeds=[
            FeedOut.model_validate(r, from_attributes=True)
            for r in db.scalars(select(Feed).order_by(Feed.name))
        ],
        abuseipdb=AbuseIpdbOut(
            enabled=settings.abuseipdb_api_key is not None,
            used_today=budget.used,
            daily_limit=settings.abuseipdb_daily_limit,
            paused_until=budget.paused_until,
        ),
        ips_known=db.scalar(select(func.count()).select_from(IpIntel)) or 0,
    )


class AbuseOut(BaseModel):
    score: int
    reports: int
    users: int
    last_reported: datetime | None
    usage: str | None
    isp: str | None
    domain: str | None
    is_tor: bool | None
    checked_at: datetime


class HostCount(BaseModel):
    host: str
    requests: int


class IpOut(BaseModel):
    ip: str
    country: str | None
    asn: int | None
    asn_org: str | None
    feeds: list[str]  # malicious feeds it's on
    tor: bool  # on the Tor exit list
    abuse: AbuseOut | None
    requests: int  # estimated, over the retention window
    first_seen: datetime | None
    last_seen: datetime | None
    hosts: list[HostCount]
    security_events: int


@router.get("/ip/{ip}", response_model=IpOut)
def ip_detail(ip: str, db: DB) -> IpOut:
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError as exc:
        raise HTTPException(422, "not an IP address") from exc
    row = db.get(IpIntel, ip)
    hits = feeds.hits(db, [ip]).get(ip, [])
    total, first, last = db.execute(
        select(
            func.coalesce(func.sum(Request.count), 0),
            func.min(Request.minute),
            func.max(Request.minute),
        ).where(Request.ip == ip)
    ).one()
    hosts = db.execute(
        select(Request.host, func.sum(Request.count).label("n"))
        .where(Request.ip == ip)
        .group_by(Request.host)
        .order_by(func.sum(Request.count).desc())
        .limit(10)
    ).all()
    events = db.scalar(
        select(func.count()).select_from(SecurityEvent).where(SecurityEvent.ip == ip)
    )
    abuse = None
    if row is not None and row.abuse_checked_at is not None:
        abuse = AbuseOut(
            score=row.abuse_score or 0,
            reports=row.abuse_reports or 0,
            users=row.abuse_users or 0,
            last_reported=row.abuse_last_reported,
            usage=row.abuse_usage,
            isp=row.abuse_isp,
            domain=row.abuse_domain,
            is_tor=row.abuse_is_tor,
            checked_at=row.abuse_checked_at,
        )
    return IpOut(
        ip=ip,
        country=row.country if row else None,
        asn=row.asn if row else None,
        asn_org=row.asn_org if row else None,
        feeds=[h.feed for h in hits if h.kind == feeds.MALICIOUS],
        tor=any(h.kind == feeds.TOR for h in hits),
        abuse=abuse,
        requests=int(total),
        first_seen=first,
        last_seen=last,
        hosts=[HostCount(host=h, requests=int(n)) for h, n in hosts],
        security_events=events or 0,
    )
