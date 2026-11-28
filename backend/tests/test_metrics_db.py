"""GET /metrics against a real database: the token, and what it reports."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from tcop import health, state
from tcop.api.app import create_app
from tcop.cli import main
from tcop.config import get_settings
from tcop.db import get_sessionmaker
from tcop.db.models import Finding, Hostname, Request, Tunnel
from tcop.exposure.jobs import CLOUDFLARED_STATE

pytestmark = pytest.mark.db

NOW = datetime.now(UTC).replace(second=0, microsecond=0)
TOKEN = "metrics-test-token"


@pytest.fixture
def client(db_env, monkeypatch):
    main(["migrate"])
    with get_sessionmaker()() as s, s.begin():
        s.execute(text("TRUNCATE requests, findings, health, tunnels, hostnames, app_state"))
    monkeypatch.setenv("TCOP_METRICS_TOKEN", TOKEN)
    get_settings.cache_clear()
    return TestClient(create_app())


def test_the_token(client, monkeypatch):
    assert client.get("/metrics").status_code == 401
    assert client.get("/metrics?token=wrong").status_code == 401
    assert client.get(f"/metrics?token={TOKEN}").status_code == 200
    res = client.get("/metrics", headers={"Authorization": f"Bearer {TOKEN}"})
    assert res.status_code == 200 and res.headers["content-type"].startswith("text/plain")
    monkeypatch.delenv("TCOP_METRICS_TOKEN")
    get_settings.cache_clear()
    assert TestClient(create_app()).get("/metrics").status_code == 404


def test_what_it_reports(client):
    with get_sessionmaker()() as s, s.begin():
        for ago, count in ((timedelta(minutes=5), 7), (timedelta(hours=3), 5)):
            s.add(
                Request(
                    zone_id="z", minute=NOW - ago, ip="203.0.113.7", country="DE",
                    host='app"x.test', path="/", method="GET", status=200, ua="", count=count,
                    bytes_out=1000, bytes_in=0, sample_interval=1, key=uuid.uuid4(),
                )
            )  # fmt: skip
        s.add(
            Finding(kind="ip", subject="203.0.113.7", status="open", verdict="malicious",
                    score=120, evidence={}, opened_at=NOW, first_seen=NOW, last_seen=NOW,
                    updated_at=NOW, reopened=0)
        )  # fmt: skip
        s.add(Tunnel(id="t1", name="media", status="down", connections=0, config_src="cloudflare",
                     first_seen=NOW, last_seen=NOW, active=True))  # fmt: skip
        s.add(Hostname(hostname="docker.test", path="", in_ingress=True, in_dns=True,
                       access="public", admin_ui="Portainer", first_seen=NOW, last_seen=NOW,
                       active=True))  # fmt: skip
        state.put(s, CLOUDFLARED_STATE, {"connectors": [
            {"name": "media", "up": True, "connections": 4, "requests": 9132.0, "errors": 12.0,
             "rtt_ms": 23.5}
        ]})  # fmt: skip
    health.record("backup", "warning", "failed")

    body = client.get("/metrics", headers={"Authorization": f"Bearer {TOKEN}"}).text
    lines = set(body.splitlines())
    assert 'tcop_requests_24h{host="app\\"x.test"} 12' in lines
    assert 'tcop_requests_1h{host="app\\"x.test"} 7' in lines
    assert "tcop_visitors_24h 1" in lines
    assert 'tcop_findings_open{verdict="malicious"} 1' in lines
    assert 'tcop_findings_open{verdict="suspicious"} 0' in lines
    assert 'tcop_health_status{check="backup",status="warning"} 1' in lines
    assert 'tcop_health_status{check="backup",status="ok"} 0' in lines
    assert 'tcop_tunnel_up{tunnel="media"} 0' in lines
    assert "tcop_admin_uis_open 1" in lines
    assert 'tcop_cloudflared_requests_total{connector="media"} 9132' in lines
    assert "# TYPE tcop_cloudflared_requests_total counter" in lines
    assert 'tcop_cloudflared_rtt_milliseconds{connector="media"} 23.5' in lines
