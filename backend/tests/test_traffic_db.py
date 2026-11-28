"""The UI's traffic endpoints against a real database: the dashboard, the live ticker, the
request log's filters and paging, and the export."""

import csv
import io
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from tcop.api.app import create_app
from tcop.cli import main
from tcop.db import get_sessionmaker
from tcop.db.models import ExposureEvent, Finding, Request, SecurityEvent, SyncCursor

pytestmark = pytest.mark.db

NOW = datetime.now(UTC).replace(second=0, microsecond=0)


@pytest.fixture
def client(db_env):
    main(["migrate"])
    with get_sessionmaker()() as s, s.begin():
        s.execute(
            text(
                "TRUNCATE findings, requests, security_events, exposure_events, sync_cursor, health"
            )
        )
    return TestClient(create_app())


def add(ip="11.0.0.1", path="/", status=200, ago=timedelta(hours=1), count=1, host="app.test",
        country="US", method="GET", ua="Mozilla/5.0"):  # fmt: skip
    with get_sessionmaker()() as s, s.begin():
        s.add(
            Request(
                zone_id="z", minute=NOW - ago, ip=ip, country=country, host=host, path=path,
                method=method, status=status, ua=ua, count=count, bytes_out=100 * count,
                bytes_in=0, sample_interval=1, key=uuid.uuid4(),
            )
        )  # fmt: skip


def finding(ip, verdict="malicious", status="open"):
    with get_sessionmaker()() as s, s.begin():
        s.add(
            Finding(
                kind="ip", subject=ip, status=status, verdict=verdict, score=120,
                evidence={"rules": [{"rule": "scanner_ua", "summary": "sqlmap"}]},
                opened_at=NOW, first_seen=NOW, last_seen=NOW, updated_at=NOW, reopened=0,
            )
        )  # fmt: skip


def test_dashboard(client):
    add(count=5)
    add(ip="11.0.0.2", country="DE", host="vault.test", count=2, ago=timedelta(hours=3))
    add(ip="2a01:4f8::1", country="DE", count=1, ago=timedelta(days=3))  # only in 7d
    finding("11.0.0.2")
    finding("11.0.0.9", verdict="suspicious")
    finding("11.0.0.8", verdict="suspicious", status="acknowledged")
    with get_sessionmaker()() as s, s.begin():
        s.add(
            SecurityEvent(
                zone_id="z", at=NOW - timedelta(minutes=30), ray_id="r1", ip="11.0.0.3",
                country="CN", host="app.test", path="/", method="GET", action="block",
                source="waf", ua="",
            )
        )  # fmt: skip
        s.add(ExposureEvent(at=NOW, kind="hostname_added", severity="info", subject="x.test",
                            message="x.test is exposed"))  # fmt: skip

    d = client.get("/api/dashboard").json()
    assert d["bucket_seconds"] == 3600 and len(d["series"]) in (24, 25)
    assert sum(b["requests"] for b in d["series"]) == d["requests"] == 7
    assert (d["ips"], d["bytes_out"], d["cf_actions"]) == (2, 700, 1)
    assert d["countries"] == [{"name": "US", "requests": 5}, {"name": "DE", "requests": 2}]
    assert [(i["ip"], i["verdict"]) for i in d["top_ips"]] == [
        ("11.0.0.1", None),
        ("11.0.0.2", "malicious"),
    ]
    assert d["hosts"][0] == {"name": "app.test", "requests": 5}
    assert (d["open_malicious"], d["open_suspicious"]) == (1, 1)
    assert [f["subject"] for f in d["findings"]] == ["11.0.0.2", "11.0.0.9"]
    assert d["events"][0]["message"] == "x.test is exposed"

    week = client.get("/api/dashboard?range=7d").json()
    assert week["requests"] == 8 and week["bucket_seconds"] == 6 * 3600
    assert client.get("/api/dashboard?range=1y").status_code == 422


def test_live(client):
    assert client.get("/api/live").json() == {
        "level": "clear", "open_malicious": 0, "open_suspicious": 0, "requests_24h": 0,
        "recent": [],
    }  # fmt: skip
    add(path="/old", ago=timedelta(hours=2))
    add(path="/new", ago=timedelta(minutes=1), count=3)
    finding("11.0.0.9", verdict="suspicious")
    live = client.get("/api/live").json()
    assert (live["level"], live["requests_24h"]) == ("suspicious", 4)
    assert [r["path"] for r in live["recent"]] == ["/new", "/old"]
    finding("11.0.0.1")
    assert client.get("/api/live").json()["level"] == "malicious"


def test_the_masthead_and_dashboard_count_the_same_24_hours(client):
    add(count=2, ago=timedelta(hours=24))  # in a partial first hour: neither counts it
    add(count=3, ago=timedelta(hours=22))
    live = client.get("/api/live").json()["requests_24h"]
    assert live == client.get("/api/dashboard").json()["requests"] == 3


def test_traffic_filters_and_paging(client):
    add(path="/.env", status=404, count=2)
    add(path="/login", status=401, host="vault.test", method="POST")
    add(ip="11.0.1.5", country="DE", path="/", status=200, ago=timedelta(days=2))
    add(ip="2a01:4f8::1", path="/", status=503)
    finding("11.0.1.5", verdict="suspicious")
    finding("2a01:4f8::1")

    def paths(**params):
        body = client.get("/api/traffic", params=params).json()
        return [r["path"] for r in body["items"]]

    body = client.get("/api/traffic").json()
    assert (body["total"], body["requests"]) == (4, 5)
    assert set(paths(status="4xx")) == {"/.env", "/login"}
    assert paths(status="503") == ["/"]
    assert set(paths(ip="11.0.0.0/16")) == {"/.env", "/login", "/"}
    assert paths(ip="11.0.1.5") == ["/"]
    assert paths(country="DE") == ["/"]
    assert paths(host="VAULT") == ["/login"]
    assert paths(path="env") == ["/.env"]
    assert paths(method="post") == ["/login"]
    assert paths(since=(NOW - timedelta(days=1)).isoformat()).count("/") == 1
    assert paths(verdict="suspicious") == ["/"]
    flagged = client.get("/api/traffic", params={"verdict": "flagged"}).json()["items"]
    assert {(r["ip"], r["verdict"]) for r in flagged} == {
        ("11.0.1.5", "suspicious"),
        ("2a01:4f8::1", "malicious"),
    }
    page = client.get("/api/traffic", params={"limit": 2, "offset": 2}).json()
    assert page["total"] == 4 and len(page["items"]) == 2
    assert client.get("/api/traffic", params={"ip": "nope"}).status_code == 422
    assert client.get("/api/traffic", params={"status": "abc"}).status_code == 422


def test_export(client):
    add(path="=HYPERLINK(1)", ua="@evil", count=2)
    add(path="/ok", status=404, ago=timedelta(hours=2))
    r = client.get("/api/traffic/export", params={"format": "csv"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert "attachment" in r.headers["content-disposition"]
    rows = list(csv.DictReader(io.StringIO(r.text)))
    assert [row["path"] for row in rows] == ["'=HYPERLINK(1)", "/ok"]
    assert rows[0]["ua"] == "'@evil" and rows[0]["count"] == "2"

    r = client.get("/api/traffic/export", params={"format": "json", "status": "404"})
    assert [row["path"] for row in r.json()] == ["/ok"]
    assert client.get("/api/traffic/export", params={"ip": "x"}).status_code == 422


def test_cursors(client):
    with get_sessionmaker()() as s, s.begin():
        s.add(SyncCursor(zone_id="z", dataset="requests", synced_until=NOW, updated_at=NOW))
    rows = client.get("/api/status/cursors").json()
    assert [(r["zone_id"], r["dataset"]) for r in rows] == [("z", "requests")]
