"""Traffic for the UI: the dashboard's figures, the masthead's live ticker, and the
searchable request log with its CSV and JSON export.

Counts are Cloudflare's estimates (sampled at busy times), summed from minute buckets.
"""

import csv
import io
import ipaddress
import json
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy import exists, func, literal, select
from sqlalchemy.orm import Session

from tcop.api.deps import DB
from tcop.api.findings import FindingOut, _out
from tcop.db import get_sessionmaker
from tcop.db.models import ExposureEvent, Finding, Request, SecurityEvent
from tcop.detect.jobs import OPEN

router = APIRouter(prefix="/api", tags=["traffic"])

# Range -> (span, bucket size).
RANGES = {
    "24h": (timedelta(hours=24), timedelta(hours=1)),
    "7d": (timedelta(days=7), timedelta(hours=6)),
    "30d": (timedelta(days=30), timedelta(days=1)),
}
ORIGIN = datetime(2000, 1, 1, tzinfo=UTC)
TOP = 10


def _verdicts(db: Session, ips: set[str]) -> dict[str, str]:
    if not ips:
        return {}
    rows = db.execute(
        select(Finding.subject, Finding.verdict).where(
            Finding.kind == "ip", Finding.subject.in_(ips)
        )
    )
    return dict(rows.all())


def _bucket(size: timedelta, column):
    return func.date_bin(literal(size), column, literal(ORIGIN))


def _floor(t: datetime, size: timedelta) -> datetime:
    return ORIGIN + ((t - ORIGIN) // size) * size


def window_start(range_: str, now: datetime) -> datetime:
    """Where a range starts: its whole buckets only, so the chart and totals agree."""
    span, size = RANGES[range_]
    return _floor(now - span, size) + size


class Bucket(BaseModel):
    t: datetime
    requests: int
    bytes_out: int
    cf_actions: int  # requests Cloudflare blocked, challenged or logged


class Share(BaseModel):
    name: str
    requests: int


class IpShare(BaseModel):
    ip: str
    country: str | None
    requests: int
    verdict: str | None


class EventOut(BaseModel):
    at: datetime
    kind: str
    severity: str
    subject: str
    message: str


class Dashboard(BaseModel):
    range: str
    bucket_seconds: int
    series: list[Bucket]
    requests: int
    bytes_out: int
    ips: int
    cf_actions: int
    countries: list[Share]
    top_ips: list[IpShare]
    hosts: list[Share]
    open_malicious: int
    open_suspicious: int
    findings: list[FindingOut]  # open ones, newest activity first
    events: list[EventOut]


@router.get("/dashboard", response_model=Dashboard)
def dashboard(db: DB, range: Literal["24h", "7d", "30d"] = "24h") -> Dashboard:
    size = RANGES[range][1]
    now = datetime.now(UTC)
    since = window_start(range, now)
    in_range = Request.minute >= since

    t = _bucket(size, Request.minute).label("bucket")
    traffic = {
        row.bucket: row
        for row in db.execute(
            select(t, func.sum(Request.count).label("n"), func.sum(Request.bytes_out).label("b"))
            .where(in_range)
            .group_by(t)
        )
    }
    et = _bucket(size, SecurityEvent.at).label("bucket")
    actions = dict(
        db.execute(select(et, func.count()).where(SecurityEvent.at >= since).group_by(et)).all()
    )
    series = []
    at = since
    while at <= now:
        row = traffic.get(at)
        series.append(
            Bucket(
                t=at,
                requests=int(row.n) if row else 0,
                bytes_out=int(row.b) if row else 0,
                cf_actions=actions.get(at, 0),
            )
        )
        at += size

    n = func.sum(Request.count)

    def top(column) -> list[Share]:
        rows = db.execute(
            select(column, n).where(in_range).group_by(column).order_by(n.desc()).limit(TOP)
        )
        return [Share(name=name or "??", requests=int(c)) for name, c in rows]

    ip_rows = db.execute(
        select(Request.ip, func.max(Request.country), n)
        .where(in_range)
        .group_by(Request.ip)
        .order_by(n.desc())
        .limit(TOP)
    ).all()
    verdicts = _verdicts(db, {str(ip) for ip, _, _ in ip_rows})
    opens = dict(
        db.execute(
            select(Finding.verdict, func.count())
            .where(Finding.status == OPEN)
            .group_by(Finding.verdict)
        ).all()
    )
    open_findings = db.scalars(
        select(Finding)
        .where(Finding.status == OPEN)
        .order_by((Finding.verdict == "malicious").desc(), Finding.last_seen.desc())
        .limit(8)
    )
    events = db.scalars(
        select(ExposureEvent).order_by(ExposureEvent.at.desc(), ExposureEvent.id.desc()).limit(8)
    )
    return Dashboard(
        range=range,
        bucket_seconds=int(size.total_seconds()),
        series=series,
        requests=sum(b.requests for b in series),
        bytes_out=sum(b.bytes_out for b in series),
        ips=db.scalar(select(func.count(func.distinct(Request.ip))).where(in_range)) or 0,
        cf_actions=sum(b.cf_actions for b in series),
        countries=top(Request.country),
        top_ips=[
            IpShare(ip=str(ip), country=c, requests=int(k), verdict=verdicts.get(str(ip)))
            for ip, c, k in ip_rows
        ],
        hosts=top(Request.host),
        open_malicious=opens.get("malicious", 0),
        open_suspicious=opens.get("suspicious", 0),
        findings=[FindingOut(**_out(f)) for f in open_findings],
        events=[EventOut.model_validate(e, from_attributes=True) for e in events],
    )


class Tick(BaseModel):
    minute: datetime
    ip: str
    country: str | None
    method: str
    host: str
    path: str
    status: int


class Live(BaseModel):
    level: Literal["clear", "suspicious", "malicious"]
    open_malicious: int
    open_suspicious: int
    requests_24h: int
    recent: list[Tick]


@router.get("/live", response_model=Live)
def live(db: DB) -> Live:
    """For the masthead: the threat level and the latest requests."""
    opens = dict(
        db.execute(
            select(Finding.verdict, func.count())
            .where(Finding.status == OPEN)
            .group_by(Finding.verdict)
        ).all()
    )
    mal, sus = opens.get("malicious", 0), opens.get("suspicious", 0)
    # The same window as the dashboard's 24h totals.
    day = window_start("24h", datetime.now(UTC))
    rows = db.scalars(select(Request).order_by(Request.minute.desc(), Request.id.desc()).limit(30))
    return Live(
        level="malicious" if mal else "suspicious" if sus else "clear",
        open_malicious=mal,
        open_suspicious=sus,
        requests_24h=db.scalar(
            select(func.coalesce(func.sum(Request.count), 0)).where(Request.minute >= day)
        )
        or 0,
        recent=[
            Tick(
                minute=r.minute,
                ip=str(r.ip),
                country=r.country,
                method=r.method,
                host=r.host,
                path=r.path,
                status=r.status,
            )
            for r in rows
        ],
    )


@dataclass
class TrafficFilter:
    since: datetime | None = None
    until: datetime | None = None
    ip: str | None = None
    country: str | None = None
    host: str | None = None
    path: str | None = None
    method: str | None = None
    status: str | None = None
    verdict: Literal["malicious", "suspicious", "flagged"] | None = None

    def where(self) -> list:
        out = []
        if self.since:
            out.append(Request.minute >= self.since)
        if self.until:
            out.append(Request.minute < self.until)
        if self.ip and self.ip.strip():
            value = self.ip.strip()
            try:
                if "/" in value:
                    out.append(Request.ip.op("<<=")(str(ipaddress.ip_network(value, strict=False))))
                else:
                    out.append(Request.ip == str(ipaddress.ip_address(value)))
            except ValueError as exc:
                raise HTTPException(422, "ip: not an IP address or network") from exc
        if self.country and self.country.strip():
            out.append(Request.country == self.country.strip().upper())
        if self.host and self.host.strip():
            out.append(Request.host.contains(self.host.strip().lower(), autoescape=True))
        if self.path and self.path.strip():
            out.append(Request.path.contains(self.path.strip(), autoescape=True))
        if self.method and self.method.strip():
            out.append(Request.method == self.method.strip().upper())
        if self.status and self.status.strip():
            s = self.status.strip().lower()
            if len(s) == 3 and s[0].isdigit() and s[1:] == "xx":
                low = int(s[0]) * 100
                out.append(Request.status.between(low, low + 99))
            elif s.isdigit():
                out.append(Request.status == int(s))
            else:
                raise HTTPException(422, "status: a code such as 404, or a class such as 4xx")
        if self.verdict:
            match = [Finding.kind == "ip", Finding.subject == func.host(Request.ip)]
            if self.verdict != "flagged":
                match.append(Finding.verdict == self.verdict)
            out.append(exists().where(*match))
        return out


def _filter(
    since: datetime | None = None,
    until: datetime | None = None,
    ip: Annotated[str | None, Query(max_length=64)] = None,
    country: Annotated[str | None, Query(max_length=8)] = None,
    host: Annotated[str | None, Query(max_length=255)] = None,
    path: Annotated[str | None, Query(max_length=500)] = None,
    method: Annotated[str | None, Query(max_length=16)] = None,
    status: Annotated[str | None, Query(max_length=3)] = None,
    verdict: Literal["malicious", "suspicious", "flagged"] | None = None,
) -> TrafficFilter:
    return TrafficFilter(since, until, ip, country, host, path, method, status, verdict)


Filter = Annotated[TrafficFilter, Depends(_filter)]


class TrafficRow(BaseModel):
    minute: datetime
    ip: str
    country: str | None
    asn: int | None
    asn_org: str | None
    host: str
    method: str
    path: str
    status: int
    ua: str
    count: int
    bytes_out: int
    verdict: str | None


class TrafficPage(BaseModel):
    total: int  # rows (minute buckets), not requests
    requests: int  # estimated requests in those rows
    items: list[TrafficRow]


def _rows(db: Session, f: TrafficFilter):
    return select(Request).where(*f.where()).order_by(Request.minute.desc(), Request.id.desc())


def _row(r: Request, verdict: str | None) -> TrafficRow:
    return TrafficRow(
        minute=r.minute,
        ip=str(r.ip),
        country=r.country,
        asn=r.asn,
        asn_org=r.asn_org,
        host=r.host,
        method=r.method,
        path=r.path,
        status=r.status,
        ua=r.ua,
        count=r.count,
        bytes_out=r.bytes_out,
        verdict=verdict,
    )


@router.get("/traffic", response_model=TrafficPage)
def traffic(
    db: DB,
    f: Filter,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> TrafficPage:
    """The request log, newest first."""
    where = f.where()
    total, requests = db.execute(
        select(func.count(), func.coalesce(func.sum(Request.count), 0)).where(*where)
    ).one()
    rows = db.scalars(_rows(db, f).limit(limit).offset(offset)).all()
    verdicts = _verdicts(db, {str(r.ip) for r in rows})
    return TrafficPage(
        total=total,
        requests=int(requests),
        items=[_row(r, verdicts.get(str(r.ip))) for r in rows],
    )


EXPORT_MAX = 100_000
COLUMNS = list(TrafficRow.model_fields)


def _cell(value) -> str:
    """CSV text, defused: paths and user agents come from strangers, and a cell starting
    with = + - @ would be a formula in a spreadsheet."""
    text = "" if value is None else value.isoformat() if isinstance(value, datetime) else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


@router.get("/traffic/export")
def export(f: Filter, format: Literal["csv", "json"] = "csv") -> StreamingResponse:
    """The filtered log (newest first, at most 100,000 rows) as a download."""
    f.where()  # a bad filter is a 422 now, not a broken download later

    def rows() -> Iterator[TrafficRow]:
        # Its own session: this runs while the response streams.
        with get_sessionmaker()() as db:
            query = _rows(db, f).limit(EXPORT_MAX).execution_options(yield_per=2000)
            batch: list[Request] = []
            for r in db.scalars(query):
                batch.append(r)
                if len(batch) == 2000:
                    yield from _with_verdicts(db, batch)
                    batch = []
            yield from _with_verdicts(db, batch)

    def as_csv() -> Iterator[str]:
        buf = io.StringIO()
        out = csv.writer(buf)
        out.writerow(COLUMNS)
        for row in rows():
            out.writerow([_cell(getattr(row, c)) for c in COLUMNS])
            if buf.tell() > 64_000:
                yield buf.getvalue()
                buf.seek(0)
                buf.truncate()
        yield buf.getvalue()

    def as_json() -> Iterator[str]:
        yield "["
        for i, row in enumerate(rows()):
            yield ("," if i else "") + json.dumps(row.model_dump(mode="json"))
        yield "]\n"

    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M")
    media = "text/csv" if format == "csv" else "application/json"
    return StreamingResponse(
        as_csv() if format == "csv" else as_json(),
        media_type=f"{media}; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="traffic-{stamp}.{format}"'},
    )


def _with_verdicts(db: Session, batch: list[Request]) -> Iterator[TrafficRow]:
    verdicts = _verdicts(db, {str(r.ip) for r in batch})
    for r in batch:
        yield _row(r, verdicts.get(str(r.ip)))
