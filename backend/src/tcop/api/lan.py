"""LAN traffic from the conntrack sensor: the sensor's report endpoint (``POST
/sensor/report``, behind TCOP_SENSOR_TOKEN) and the Traffic page's LAN tab."""

import csv
import hmac
import io
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address, IPv6Address
from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, select, text

from tcop import state
from tcop.api.auth import FailedLogins
from tcop.api.blocklist import _token
from tcop.api.deps import DB
from tcop.api.traffic import _cell, window_start
from tcop.config import get_settings
from tcop.db import get_sessionmaker
from tcop.db.models import Finding, LanDevice, LanFlow, LanPort
from tcop.detect.jobs import OPEN
from tcop.intel import feeds
from tcop.lan.store import STATE, store_report

sensor_router = APIRouter(tags=["lan"])
router = APIRouter(prefix="/api/lan", tags=["lan"])
_failures = FailedLogins()
MAX_FLOWS = 250_000


class FlowIn(BaseModel):
    minute: datetime
    direction: Literal["in", "out"]
    peer: IPv4Address | IPv6Address
    port: int = Field(ge=0, le=65535)
    proto: Literal["tcp", "udp"]
    connections: int = Field(ge=0)
    bytes: int | None = Field(default=None, ge=0)


class ReportIn(BaseModel):
    version: str = Field(max_length=64)
    started_at: datetime
    accounting: bool | None
    events: int = Field(ge=0)
    kept: int = Field(ge=0)
    dropped: int = Field(ge=0)
    error: str | None = Field(default=None, max_length=1000)
    nas_addresses: list[str] = Field(max_length=256)
    container_networks: list[str] = Field(max_length=256)
    flows: list[FlowIn] = Field(max_length=MAX_FLOWS)


@sensor_router.post("/sensor/report")
def report(body: ReportIn, request: Request, db: DB) -> dict:
    settings = get_settings()
    if settings.sensor_token is None:
        raise HTTPException(404, "the LAN sensor is off (set TCOP_SENSOR_TOKEN)")
    client = request.client.host if request.client else "?"
    if _failures.locked(client):
        raise HTTPException(429, "too many bad tokens; try again in a few minutes")
    expected = settings.sensor_token.get_secret_value().encode()
    if not hmac.compare_digest(_token(request).encode(), expected):
        _failures.record(client)
        raise HTTPException(401, "bad or missing token")
    data = body.model_dump(mode="json")
    data["flows"] = [
        {**f.model_dump(), "peer": str(f.peer), "minute": f.minute.astimezone(UTC)}
        for f in body.flows
    ]
    with db.begin():
        stored = store_report(db, data, datetime.now(UTC))
    return {"stored": stored}


# --- the Traffic page's LAN tab -------------------------------------------------------


class PortRow(BaseModel):
    port: int
    proto: str
    connections: int
    bytes: int | None
    clients: int
    last_seen: datetime
    container_name: str | None


class ClientRow(BaseModel):
    ip: str
    name: str | None
    connections: int
    bytes: int | None
    ports: list[int]
    first_seen: datetime | None  # ever, by the sensor
    last_seen: datetime
    verdict: str | None  # its open finding's


class OutboundRow(BaseModel):
    ip: str
    port: int
    proto: str
    connections: int
    bytes: int | None
    last_seen: datetime
    feeds: list[str]  # malicious feeds it's on
    verdict: str | None


class SensorOut(BaseModel):
    enabled: bool
    last_report: str | None
    accounting: bool | None
    nas_addresses: list[str]


class LanSummary(BaseModel):
    range: str
    sensor: SensorOut
    ports: list[PortRow]
    clients: list[ClientRow]
    outbound: list[OutboundRow]


Range = Literal["1h", "24h", "7d", "30d"]
TOP = 200


def _since(range_: str, now: datetime) -> datetime:
    return now - timedelta(hours=1) if range_ == "1h" else window_start(range_, now)


def _open_verdicts(db, kind: str, subjects: list[str]) -> dict[str, str]:
    if not subjects:
        return {}
    return dict(
        db.execute(
            select(Finding.subject, Finding.verdict).where(
                Finding.kind == kind, Finding.status == OPEN, Finding.subject.in_(subjects)
            )
        ).all()
    )


_PORTS = text("""
    SELECT port, proto, sum(connections), sum(bytes), count(DISTINCT peer), max(minute)
    FROM lan_flows WHERE direction = 'in' AND minute >= :since
    GROUP BY port, proto ORDER BY sum(connections) DESC LIMIT :top
""")
_CLIENTS = text("""
    SELECT host(peer), sum(connections), sum(bytes), array_agg(DISTINCT port), max(minute)
    FROM lan_flows WHERE direction = 'in' AND minute >= :since
    GROUP BY peer ORDER BY sum(connections) DESC LIMIT :top
""")
_OUTBOUND = text("""
    SELECT host(peer), port, proto, sum(connections), sum(bytes), max(minute)
    FROM lan_flows WHERE direction = 'out' AND minute >= :since
    GROUP BY peer, port, proto ORDER BY sum(connections) DESC LIMIT 20000
""")


@router.get("/summary", response_model=LanSummary)
def summary(db: DB, range: Range = "24h") -> LanSummary:
    now = datetime.now(UTC)
    params = {"since": _since(range, now), "top": TOP}
    report = state.get(db, STATE) or {}
    containers = {(p.port, p.proto): p.container_name for p in db.scalars(select(LanPort))}
    ports = [
        PortRow(
            port=port,
            proto=proto,
            connections=n,
            bytes=b,
            clients=c,
            last_seen=last,
            container_name=containers.get((port, proto)),
        )
        for port, proto, n, b, c, last in db.execute(_PORTS, params)
    ]
    client_rows = db.execute(_CLIENTS, params).all()
    ips = [r[0] for r in client_rows]
    devices = (
        {str(d.ip): d for d in db.scalars(select(LanDevice).where(LanDevice.ip.in_(ips)))}
        if ips
        else {}
    )
    verdicts = _open_verdicts(db, "lan", ips)
    clients = [
        ClientRow(
            ip=ip,
            name=devices[ip].name if ip in devices else None,
            connections=n,
            bytes=b,
            ports=sorted(p)[:20],
            first_seen=devices[ip].first_seen if ip in devices else None,
            last_seen=last,
            verdict=verdicts.get(ip),
        )
        for ip, n, b, p, last in client_rows
    ]
    out_rows = db.execute(_OUTBOUND, params).all()
    remote = sorted({r[0] for r in out_rows})
    bad = {
        ip: [h.feed for h in found if h.kind == feeds.MALICIOUS]
        for ip, found in feeds.hits(db, remote).items()
    }
    out_verdicts = _open_verdicts(db, "outbound", remote)
    outbound = [
        OutboundRow(
            ip=ip,
            port=port,
            proto=proto,
            connections=n,
            bytes=b,
            last_seen=last,
            feeds=bad.get(ip, []),
            verdict=out_verdicts.get(ip),
        )
        for ip, port, proto, n, b, last in out_rows
    ]
    # Flagged ones first, then the busiest.
    outbound.sort(key=lambda r: (not r.feeds, -r.connections))
    return LanSummary(
        range=range,
        sensor=SensorOut(
            enabled=get_settings().sensor_token is not None,
            last_report=report.get("last_report"),
            accounting=report.get("accounting"),
            nas_addresses=report.get("nas_addresses", []),
        ),
        ports=ports,
        clients=clients,
        outbound=outbound[:TOP],
    )


EXPORT_MAX = 100_000
COLUMNS = ["minute", "direction", "peer", "port", "proto", "connections", "bytes"]


@router.get("/export")
def export(range: Range = "24h", direction: Literal["in", "out", "all"] = "in"):
    """The LAN flows (newest first, at most 100,000 rows) as CSV."""
    since = _since(range, datetime.now(UTC))

    def rows() -> Iterator[str]:
        buf = io.StringIO()
        out = csv.writer(buf)
        out.writerow(COLUMNS)
        query = select(LanFlow).where(LanFlow.minute >= since)
        if direction != "all":
            query = query.where(LanFlow.direction == direction)
        query = query.order_by(LanFlow.minute.desc()).limit(EXPORT_MAX)
        with get_sessionmaker()() as db:
            for f in db.scalars(query.execution_options(yield_per=2000)):
                out.writerow([_cell(getattr(f, c)) for c in COLUMNS])
                if buf.tell() > 64_000:
                    yield buf.getvalue()
                    buf.seek(0)
                    buf.truncate()
        yield buf.getvalue()

    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M")
    return StreamingResponse(
        rows(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="lan-{stamp}.csv"'},
    )


def last_connections(db) -> dict[tuple[int, str], datetime]:
    """When each NAS port last had a LAN connection, for the Exposure page."""
    return {
        (port, proto): last
        for port, proto, last in db.execute(
            select(LanFlow.port, LanFlow.proto, func.max(LanFlow.minute))
            .where(LanFlow.direction == "in")
            .group_by(LanFlow.port, LanFlow.proto)
        )
    }
