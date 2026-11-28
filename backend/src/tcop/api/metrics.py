"""``GET /metrics``: Prometheus metrics, behind TCOP_METRICS_TOKEN (docs/metrics.md).

Everything is computed from the database at scrape time, so the numbers are gauges over a
window ("requests in the last hour"), not counters: the traffic itself comes from
Cloudflare in 5-minute batches and is pruned after 30 days, so a counter would only mislead.
cloudflared's own counters are passed through as counters.
"""

import hmac
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import PlainTextResponse
from sqlalchemy import func, select

from tcop import __version__, state
from tcop.api.auth import FailedLogins
from tcop.api.blocklist import _token
from tcop.api.deps import DB
from tcop.api.traffic import window_start
from tcop.blocklist.store import current
from tcop.config import get_settings
from tcop.db.models import (
    Finding,
    HealthCheck,
    Hostname,
    LanFlow,
    LanPort,
    Notification,
    SyncCursor,
    Tunnel,
    WanPort,
)
from tcop.db.models import (
    Request as Req,
)
from tcop.exposure.access import LOGIN
from tcop.exposure.cloudflare import UP
from tcop.exposure.jobs import CLOUDFLARED_STATE
from tcop.lan.store import STATE as SENSOR_STATE

router = APIRouter(tags=["metrics"])
_failures = FailedLogins()
CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"


def _escape(value: object) -> str:
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


class Exposition:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def metric(
        self, name: str, kind: str, help_: str, samples: Iterable[tuple[dict, float | None]]
    ) -> None:
        self.lines += [f"# HELP {name} {help_}", f"# TYPE {name} {kind}"]
        for labels, value in samples:
            if value is None:
                continue
            text = ",".join(f'{k}="{_escape(v)}"' for k, v in labels.items())
            self.lines.append(f"{name}{{{text}}} {value:g}" if text else f"{name} {value:g}")

    def gauge(self, name: str, help_: str, samples) -> None:
        self.metric(name, "gauge", help_, samples)

    def text(self) -> str:
        return "\n".join(self.lines) + "\n"


def collect(db, now: datetime) -> str:
    out = Exposition()
    out.gauge(
        "tcop_build_info",
        "The running build.",
        [({"version": __version__, "commit": get_settings().git_sha}, 1)],
    )

    day, hour = window_start("24h", now), now - timedelta(hours=1)
    by_host = db.execute(
        select(
            Req.host,
            func.sum(Req.count),
            func.sum(Req.count).filter(Req.minute >= hour),
            func.sum(Req.bytes_out),
        )
        .where(Req.minute >= day)
        .group_by(Req.host)
    ).all()
    out.gauge(
        "tcop_requests_24h",
        "Requests per hostname over the last 24 whole hours (Cloudflare's sampled estimate).",
        [({"host": h}, n) for h, n, _, _ in by_host],
    )
    out.gauge(
        "tcop_requests_1h",
        "Requests per hostname in the last hour.",
        [({"host": h}, n or 0) for h, _, n, _ in by_host],
    )
    out.gauge(
        "tcop_bytes_out_24h",
        "Bytes served per hostname over the last 24 whole hours.",
        [({"host": h}, b) for h, _, _, b in by_host],
    )
    visitors = db.scalar(select(func.count(func.distinct(Req.ip))).where(Req.minute >= day))
    out.gauge(
        "tcop_visitors_24h",
        "Distinct client IPs over the last 24 whole hours.",
        [({}, visitors or 0)],
    )

    open_findings = dict(
        db.execute(
            select(Finding.verdict, func.count())
            .where(Finding.status == "open")
            .group_by(Finding.verdict)
        ).all()
    )
    out.gauge(
        "tcop_findings_open",
        "Open findings by verdict.",
        [({"verdict": v}, open_findings.get(v, 0)) for v in ("suspicious", "malicious")],
    )

    checks = db.scalars(select(HealthCheck).order_by(HealthCheck.name)).all()
    out.gauge(
        "tcop_health_status",
        "Each health check's status (1 for the current one).",
        [
            ({"check": c.name, "status": s}, int(c.status == s))
            for c in checks
            for s in ("ok", "warning", "error", "disabled")
        ],
    )

    tunnels = db.scalars(select(Tunnel).where(Tunnel.active)).all()
    out.gauge(
        "tcop_tunnel_up",
        "Whether Cloudflare reports the tunnel connected.",
        [({"tunnel": t.name}, int(t.status in UP)) for t in tunnels],
    )
    out.gauge(
        "tcop_tunnel_connections",
        "The tunnel's connections, as Cloudflare reports.",
        [({"tunnel": t.name}, t.connections) for t in tunnels],
    )

    hosts = db.scalars(select(Hostname).where(Hostname.active, Hostname.in_ingress)).all()
    out.gauge("tcop_hostnames_exposed", "Hostnames with an ingress rule.", [({}, len(hosts))])
    out.gauge(
        "tcop_hostnames_access_login",
        "Exposed hostnames behind a Cloudflare Access login.",
        [({}, sum(h.access == LOGIN for h in hosts))],
    )
    out.gauge(
        "tcop_admin_uis_open",
        "Admin UIs reachable without an Access login.",
        [({}, sum(bool(h.admin_ui) and h.access not in (None, LOGIN) for h in hosts))],
    )
    lan = db.scalar(select(func.count()).select_from(LanPort).where(LanPort.open))
    wan = db.scalar(select(func.count()).select_from(WanPort).where(WanPort.open))
    out.gauge("tcop_lan_ports_open", "Ports open on the NAS.", [({}, lan or 0)])
    out.gauge(
        "tcop_wan_ports_open", "Ports the internet sees open on the WAN IP.", [({}, wan or 0)]
    )

    blocked: dict[str, int] = {}
    for entry in current(db, now):
        blocked[entry.source] = blocked.get(entry.source, 0) + 1
    out.gauge(
        "tcop_blocklist_entries",
        "Blocklist entries in force, by source.",
        [({"source": s}, blocked.get(s, 0)) for s in ("auto", "manual")],
    )

    cursors = db.scalars(select(SyncCursor)).all()
    out.gauge(
        "tcop_ingest_lag_seconds",
        "How far behind now the Cloudflare pull is.",
        [
            (
                {"zone": c.zone_id, "dataset": c.dataset},
                round((now - c.synced_until).total_seconds()),
            )
            for c in cursors
        ],
    )

    sent = dict(
        db.execute(
            select(Notification.ok, func.count())
            .where(Notification.created_at >= now - timedelta(days=1))
            .group_by(Notification.ok)
        ).all()
    )
    out.gauge(
        "tcop_notifications_24h",
        "Notifications tried in the last 24 hours.",
        [({"ok": "true"}, sent.get(True, 0)), ({"ok": "false"}, sent.get(False, 0))],
    )

    connectors = (state.get(db, CLOUDFLARED_STATE) or {}).get("connectors", [])
    c_label = [({"connector": c["name"]}, c) for c in connectors]
    out.gauge(
        "tcop_cloudflared_up",
        "Whether the connector's metrics answer and it has connections to Cloudflare.",
        [(lb, int(c["up"])) for lb, c in c_label],
    )
    out.gauge(
        "tcop_cloudflared_connections",
        "The connector's connections to Cloudflare's edge.",
        [(lb, c["connections"]) for lb, c in c_label],
    )
    out.metric(
        "tcop_cloudflared_requests_total",
        "counter",
        "Requests the connector proxied (cloudflared's counter).",
        [(lb, c["requests"]) for lb, c in c_label],
    )
    out.metric(
        "tcop_cloudflared_request_errors_total",
        "counter",
        "Requests that failed to reach the origin (cloudflared's counter).",
        [(lb, c["errors"]) for lb, c in c_label],
    )
    out.gauge(
        "tcop_cloudflared_rtt_milliseconds",
        "Smoothed round-trip time to the edge.",
        [(lb, c["rtt_ms"]) for lb, c in c_label],
    )

    lan_flows = db.execute(
        select(LanFlow.proto, LanFlow.port, func.sum(LanFlow.connections))
        .where(LanFlow.direction == "in", LanFlow.minute >= hour)
        .group_by(LanFlow.proto, LanFlow.port)
    ).all()
    out.gauge(
        "tcop_lan_connections_1h",
        "LAN connections per NAS port in the last hour, from the sensor.",
        [({"proto": proto, "port": port}, n) for proto, port, n in lan_flows],
    )
    sensor = state.get(db, SENSOR_STATE) or {}
    if sensor.get("last_report"):
        age = now - datetime.fromisoformat(sensor["last_report"])
        out.gauge(
            "tcop_sensor_report_age_seconds",
            "Seconds since the LAN sensor's last report.",
            [({}, round(age.total_seconds()))],
        )
    return out.text()


@router.get("/metrics", response_class=PlainTextResponse)
def metrics(request: Request, db: DB) -> PlainTextResponse:
    settings = get_settings()
    if settings.metrics_token is None:
        raise HTTPException(404, "metrics are off (set TCOP_METRICS_TOKEN)")
    client = request.client.host if request.client else "?"
    if _failures.locked(client):
        raise HTTPException(429, "too many bad tokens; try again in a few minutes")
    expected = settings.metrics_token.get_secret_value().encode()
    if not hmac.compare_digest(_token(request).encode(), expected):
        _failures.record(client)
        raise HTTPException(401, "bad or missing token")
    return PlainTextResponse(collect(db, datetime.now(UTC)), media_type=CONTENT_TYPE)
