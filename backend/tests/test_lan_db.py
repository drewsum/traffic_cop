"""LAN traffic against a real database: the sensor's reports, the LAN tab's API, the sensor
health check, LAN detection, and the Exposure page's last connection per port."""

import asyncio
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from tcop import state
from tcop.api.app import create_app
from tcop.blocklist import jobs as blocklist_jobs
from tcop.cli import main
from tcop.config import get_settings
from tcop.db import get_sessionmaker
from tcop.db.models import (
    AllowEntry,
    BlockEntry,
    Feed,
    FeedEntry,
    Finding,
    HealthCheck,
    LanDevice,
    LanFlow,
    LanPort,
)
from tcop.detect import jobs as detect
from tcop.lan import jobs as lan_jobs
from tcop.lan.store import STATE
from tcop.retention import purge

pytestmark = pytest.mark.db

TOKEN = "sensor-test-token"
NOW = datetime.now(UTC).replace(second=0, microsecond=0)
CLIENT = "10.20.0.50"
BAD = "11.1.2.3"


@pytest.fixture
def db(db_env, monkeypatch):
    main(["migrate"])
    with get_sessionmaker()() as s, s.begin():
        s.execute(
            text(
                "TRUNCATE lan_flows, lan_devices, lan_ports, findings, app_state, health, feeds, "
                "feed_entries, allowlist, blocklist, requests, security_events, hostnames"
            )
        )
        state.put(s, detect.STATE, {"last_run": NOW.isoformat()})
    monkeypatch.setenv("TCOP_SENSOR_TOKEN", TOKEN)
    get_settings.cache_clear()
    return get_settings()


def report(flows, **extra) -> dict:
    return {
        "version": "test",
        "started_at": (NOW - timedelta(hours=1)).isoformat(),
        "accounting": True,
        "events": 100,
        "kept": 10,
        "dropped": 0,
        "nas_addresses": ["10.20.0.10"],
        "container_networks": ["172.18.0.0/16"],
        "flows": flows,
        **extra,
    }


def flow(peer=CLIENT, port=445, minute=NOW - timedelta(minutes=5), n=1, b=None, direction="in"):
    return {
        "minute": minute.isoformat(), "direction": direction, "peer": peer, "port": port,
        "proto": "tcp", "connections": n, "bytes": b,
    }  # fmt: skip


def post(client, body, token=TOKEN):
    return client.post("/sensor/report", json=body, headers={"Authorization": f"Bearer {token}"})


def test_reports_need_the_token_and_add_up(db, monkeypatch):
    client = TestClient(create_app())
    assert post(client, report([]), token="wrong").status_code == 401
    assert post(client, report([flow(n=2)])).json() == {"stored": 1}
    # The same minute again (a later report) adds to it; bytes appear once counted.
    assert post(client, report([flow(n=3, b=500), flow(n=1, b=100)])).json() == {"stored": 1}
    first = NOW - timedelta(hours=2)
    post(client, report([flow(minute=first)]))
    with get_sessionmaker()() as s:
        rows = s.scalars(select(LanFlow).order_by(LanFlow.minute)).all()
        assert [(r.connections, r.bytes) for r in rows] == [(1, None), (6, 600)]
        device = s.scalar(select(LanDevice))
        assert (str(device.ip), device.first_seen, device.last_seen) == (
            CLIENT, first, NOW - timedelta(minutes=5),
        )  # fmt: skip
        saved = state.get(s, STATE)
        assert saved["first_report"] <= saved["last_report"] and "flows" not in saved
    assert post(client, report([flow(peer="not-an-ip")])).status_code == 422
    monkeypatch.delenv("TCOP_SENSOR_TOKEN")
    get_settings.cache_clear()
    assert post(TestClient(create_app()), report([])).status_code == 404


def _feed(ip: str) -> None:
    with get_sessionmaker()() as s, s.begin():
        s.add(Feed(name="firehol_level1", kind="malicious", urls=[], entries=1, attempted_at=NOW))
        s.add(FeedEntry(feed="firehol_level1", network=f"{ip}/32"))


def test_the_lan_tab(db):
    client = TestClient(create_app())
    _feed(BAD)
    with get_sessionmaker()() as s, s.begin():
        s.add(LanPort(port=445, proto="tcp", via_docker=False, via_scan=True, open=True,
                      first_seen=NOW, last_seen=NOW))  # fmt: skip
    post(
        client,
        report([
            flow(n=4, b=1000), flow(port=22, n=1), flow(peer="10.20.0.51", n=2),
            flow(peer=BAD, port=4444, direction="out"),
            flow(peer="1.1.1.1", port=53, n=9, direction="out"),
        ]),
    )  # fmt: skip
    data = client.get("/api/lan/summary?range=24h").json()
    assert data["sensor"]["enabled"] and data["sensor"]["accounting"] is True
    assert [(p["port"], p["connections"], p["clients"]) for p in data["ports"]] == [
        (445, 6, 2), (22, 1, 1),
    ]  # fmt: skip
    assert data["clients"][0]["ip"] == CLIENT and data["clients"][0]["ports"] == [22, 445]
    assert [(o["ip"], o["feeds"]) for o in data["outbound"]] == [
        (BAD, ["firehol_level1"]), ("1.1.1.1", []),
    ]  # flagged first  # fmt: skip
    csv = client.get("/api/lan/export?range=24h&direction=all").text.splitlines()
    assert csv[0] == "minute,direction,peer,port,proto,connections,bytes" and len(csv) == 6
    exposure = client.get("/api/exposure").json()
    assert exposure["lan_ports"][0]["last_connection"] is not None


def _health(settings, now=NOW) -> HealthCheck:
    asyncio.run(lan_jobs.run_sensor(settings, now))
    with get_sessionmaker()() as s:
        return s.get(HealthCheck, "sensor")


def test_sensor_health(db, monkeypatch):
    async def name(ip):
        return "laptop.lan"

    monkeypatch.setattr(lan_jobs, "_name", name)
    assert _health(db).status == "warning"  # no report yet
    post(TestClient(create_app()), report([flow(n=3)], accounting=False))
    check = _health(db)
    assert check.status == "ok" and "3 LAN connections from 1 clients" in check.message
    assert "nf_conntrack_acct" in check.message
    with get_sessionmaker()() as s:
        assert s.scalar(select(LanDevice.name)) == "laptop.lan"
    assert _health(db, NOW + timedelta(minutes=10)).status == "error"  # gone quiet
    failed = report([], error="conntrack exited (1): Operation not permitted")
    post(TestClient(create_app()), failed)
    assert "can't read connections" in _health(db).message
    monkeypatch.delenv("TCOP_SENSOR_TOKEN")
    get_settings.cache_clear()
    assert _health(get_settings()).status == "disabled"


def test_lan_detection_opens_findings_that_never_reach_the_blocklist(db):
    _feed(BAD)
    client = TestClient(create_app())
    burst = [flow(port=22, n=20, minute=NOW - timedelta(minutes=m)) for m in range(1, 4)]
    post(client, report([*burst, flow(peer=BAD, port=4444, direction="out", n=2)]))
    with get_sessionmaker()() as s, s.begin():
        s.add(AllowEntry(network="10.20.0.99/32", created_at=NOW))
    post(client, report([flow(peer="10.20.0.99", port=22, n=500)]))  # allowlisted: ignored
    asyncio.run(detect.run(db, NOW))
    with get_sessionmaker()() as s:
        found = {(f.kind, f.subject): f for f in s.scalars(select(Finding))}
        assert set(found) == {("lan", CLIENT), ("outbound", BAD)}
        brute = found[("lan", CLIENT)]
        assert (brute.verdict, brute.score, brute.evidence["connections"]) == ("suspicious", 60, 60)
        assert brute.evidence["ports"] == [22]
        assert found[("outbound", BAD)].verdict == "suspicious"
        assert "and 2 LAN peers" in s.get(HealthCheck, "detection").message
    asyncio.run(blocklist_jobs.run(db, NOW))
    with get_sessionmaker()() as s:
        assert s.scalars(select(BlockEntry)).all() == []


def test_retention_covers_lan_flows(db):
    post(TestClient(create_app()), report([flow(minute=NOW - timedelta(days=40))]))
    deleted = purge(db, NOW)
    assert deleted["lan_flows"] == 1
