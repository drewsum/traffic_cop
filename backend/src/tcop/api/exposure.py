"""The exposed surface: tunnels, hostnames and their containers, LAN and WAN ports, and the
history of changes."""

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter
from pydantic import BaseModel
from sqlalchemy import func, select

from tcop import state
from tcop.api.deps import DB
from tcop.api.lan import last_connections
from tcop.config import get_settings
from tcop.db.models import ExposureEvent, Hostname, LanPort, Request, Tunnel, WanPort
from tcop.exposure.jobs import CLOUDFLARED_STATE
from tcop.exposure.store import tunneled_ports

router = APIRouter(prefix="/api", tags=["exposure"])


class TunnelOut(BaseModel):
    id: str
    name: str
    status: str
    connections: int
    config_src: str
    first_seen: datetime
    last_seen: datetime
    active: bool


class HostnameOut(BaseModel):
    hostname: str
    path: str
    tunnel: str | None
    service: str | None
    in_ingress: bool
    in_dns: bool
    # DNS points at a different tunnel than the one whose rule serves the hostname.
    dns_mismatch: bool
    container_name: str | None
    container_image: str | None
    container_status: str | None
    access: str | None  # public | bypass | partial | everyone | login; None: not read
    access_app: str | None
    admin_ui: str | None
    first_seen: datetime
    last_request: datetime | None
    requests_24h: int


class LanPortOut(BaseModel):
    port: int
    proto: str
    open: bool
    via_docker: bool
    via_scan: bool
    container_name: str | None
    container_image: str | None
    tunneled_by: list[str]  # empty: reachable on the LAN only
    first_seen: datetime
    last_seen: datetime
    last_connection: datetime | None  # from a LAN client, by the sensor (docs/lan-traffic.md)


class WanOut(BaseModel):
    ip: str | None
    checked_at: str | None
    open_ports: list[int]
    vulns: list[str]


class EventOut(BaseModel):
    at: datetime
    kind: str
    severity: str
    subject: str
    message: str


class ConnectorOut(BaseModel):
    name: str
    up: bool
    error: str | None
    connections: int
    req_per_min: float | None
    err_per_min: float | None
    concurrent: int
    rtt_ms: float | None
    version: str | None
    locations: list[str]


class ExposureOut(BaseModel):
    tunnels: list[TunnelOut]
    connectors: list[ConnectorOut]
    connectors_checked_at: str | None
    hostnames: list[HostnameOut]
    lan_ports: list[LanPortOut]
    wan: WanOut
    events: list[EventOut]


@router.get("/exposure", response_model=ExposureOut)
def exposure(db: DB, events: int = 100) -> ExposureOut:
    now = datetime.now(UTC)
    tunnels = db.scalars(select(Tunnel).order_by(Tunnel.active.desc(), Tunnel.name)).all()
    names = {t.id: t.name for t in tunnels}
    hostnames = db.scalars(
        select(Hostname).where(Hostname.active).order_by(Hostname.hostname, Hostname.path)
    ).all()

    hosts = list({h.hostname for h in hostnames})
    traffic = {}
    if hosts:
        day_ago = now - timedelta(days=1)
        traffic = {
            host: (last, recent or 0)
            for host, last, recent in db.execute(
                select(
                    Request.host,
                    func.max(Request.minute),
                    func.sum(Request.count).filter(Request.minute >= day_ago),
                )
                .where(Request.host.in_(hosts))
                .group_by(Request.host)
            )
        }

    tunneled = tunneled_ports(hostnames, get_settings().nas_host)
    lan = db.scalars(select(LanPort).order_by(LanPort.open.desc(), LanPort.port)).all()
    lan_last = last_connections(db)
    wan_state = state.get(db, "wan") or {}
    wan_open = db.scalars(select(WanPort.port).where(WanPort.open).order_by(WanPort.port)).all()
    recent = db.scalars(
        select(ExposureEvent)
        .order_by(ExposureEvent.at.desc(), ExposureEvent.id.desc())
        .limit(max(1, min(events, 1000)))
    ).all()

    cloudflared = state.get(db, CLOUDFLARED_STATE) or {}
    return ExposureOut(
        tunnels=[TunnelOut.model_validate(t, from_attributes=True) for t in tunnels],
        connectors=[ConnectorOut.model_validate(c) for c in cloudflared.get("connectors", [])],
        connectors_checked_at=cloudflared.get("checked_at"),
        hostnames=[
            HostnameOut(
                hostname=h.hostname,
                path=h.path,
                tunnel=names.get(h.tunnel_id or "", h.tunnel_id),
                service=h.service,
                in_ingress=h.in_ingress,
                in_dns=h.in_dns,
                dns_mismatch=bool(
                    h.in_ingress and h.in_dns and h.dns_tunnel_id and h.dns_tunnel_id != h.tunnel_id
                ),
                container_name=h.container_name,
                container_image=h.container_image,
                container_status=h.container_status,
                access=h.access,
                access_app=h.access_app,
                admin_ui=h.admin_ui,
                first_seen=h.first_seen,
                last_request=traffic.get(h.hostname, (None, 0))[0],
                requests_24h=traffic.get(h.hostname, (None, 0))[1],
            )
            for h in hostnames
        ],
        lan_ports=[
            LanPortOut(
                port=p.port,
                proto=p.proto,
                open=p.open,
                via_docker=p.via_docker,
                via_scan=p.via_scan,
                container_name=p.container_name,
                container_image=p.container_image,
                tunneled_by=tunneled.get(p.port, []) if p.proto == "tcp" else [],
                first_seen=p.first_seen,
                last_seen=p.last_seen,
                last_connection=lan_last.get((p.port, p.proto)),
            )
            for p in lan
        ],
        wan=WanOut(
            ip=wan_state.get("ip"),
            checked_at=wan_state.get("checked_at"),
            open_ports=list(wan_open),
            vulns=wan_state.get("vulns") or [],
        ),
        events=[EventOut.model_validate(e, from_attributes=True) for e in recent],
    )
