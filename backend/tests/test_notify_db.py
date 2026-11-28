"""Sending against a real database: what's due, deduplication, the hourly cap, health grace,
the digest, and the notifications API (Apprise replaced by a recorder)."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from tcop import notify, state
from tcop.api.app import create_app
from tcop.cli import main
from tcop.config import get_settings
from tcop.db import get_sessionmaker
from tcop.db.models import ExposureEvent, Finding, HealthCheck, Notification, Request

pytestmark = pytest.mark.db

NOW = datetime.now(UTC).replace(microsecond=0)


class Recorder(notify.Notifier):
    def __init__(self, settings, fail: bool = False) -> None:
        super().__init__(settings)
        self.sent: list[tuple[str, str, str]] = []
        self.fail = fail

    @property
    def services(self) -> int:
        return 1

    def send(self, title, body, level="info"):
        if self.fail:
            raise notify.NotifyError("smtp down")
        self.sent.append((title, body, level))


@pytest.fixture
def db(db_env, monkeypatch):
    main(["migrate"])
    with get_sessionmaker()() as s, s.begin():
        s.execute(
            text("TRUNCATE notifications, findings, exposure_events, health, app_state, requests")
        )
    return get_settings()


def settings_with(monkeypatch, **env):
    for k, v in env.items():
        monkeypatch.setenv(f"TCOP_{k.upper()}", v)
    get_settings.cache_clear()
    return get_settings()


def add_finding(subject="11.0.0.1", verdict="malicious", opened=NOW, alerted=None):
    with get_sessionmaker()() as s, s.begin():
        s.add(
            Finding(
                kind="ip", subject=subject, status="open", verdict=verdict, score=120,
                evidence={"rules": [{"rule": "scanner_ua", "points": 60, "summary": "sqlmap"}]},
                opened_at=opened, alerted_at=alerted, first_seen=opened, last_seen=opened,
                updated_at=opened, reopened=0,
            )
        )  # fmt: skip


def add_event(severity="info", at=NOW, message="x.test is exposed."):
    with get_sessionmaker()() as s, s.begin():
        s.add(ExposureEvent(at=at, kind="k", severity=severity, subject="x", message=message))


def round_(settings, recorder, now=NOW) -> int:
    with get_sessionmaker()() as s:
        return notify.send_pending(s, settings, recorder, now)


def test_findings_and_exposure_alert_once(db):
    add_finding()
    add_finding(subject="11.0.0.2", verdict="suspicious")
    add_finding(subject="11.0.0.3", alerted=NOW)  # already told
    add_finding(subject="11.0.0.4", opened=NOW - timedelta(days=3))  # too old to be news
    add_event()
    add_event(at=NOW - timedelta(days=3), message="old news")
    r = Recorder(db)
    assert round_(db, r) == 2
    titles = [t for t, _, _ in r.sent]
    assert titles == [
        "Traffic Cop: 1 malicious, 1 suspicious findings",
        "Traffic Cop: x.test is exposed.",
    ]
    assert "11.0.0.3" not in r.sent[0][1] and "11.0.0.4" not in r.sent[0][1]
    assert round_(db, r) == 0  # nothing new

    # Reopened (opened after the last alert): alerts again.
    with get_sessionmaker()() as s, s.begin():
        f = s.scalar(select(Finding).where(Finding.subject == "11.0.0.1"))
        f.opened_at = NOW + timedelta(minutes=5)
    assert round_(db, r, NOW + timedelta(minutes=6)) == 1
    assert r.sent[-1][0] == "Traffic Cop: malicious IP 11.0.0.1"


def test_thresholds(db, monkeypatch):
    settings = settings_with(monkeypatch, notify_min_verdict="malicious", notify_exposure="warning")
    add_finding(verdict="suspicious")
    add_event(severity="info")
    r = Recorder(settings)
    assert round_(settings, r) == 0
    add_event(severity="warning", message="Port 9000/tcp is open on the NAS.")
    assert round_(settings, r) == 1 and "9000" in r.sent[0][0]


def test_the_hourly_cap_and_failures(db, monkeypatch):
    settings = settings_with(monkeypatch, notify_max_per_hour="1")
    add_finding()
    add_event()
    broken = Recorder(settings, fail=True)
    assert round_(settings, broken) == 0
    with get_sessionmaker()() as s:
        logged = s.scalars(select(Notification)).all()
        assert [(n.kind, n.ok, n.error) for n in logged] == [("finding", False, "smtp down")]
    # The failed try used the hour's one message; both wait.
    r = Recorder(settings)
    assert round_(settings, r) == 0
    assert round_(settings, r, NOW + timedelta(minutes=61)) == 1
    assert round_(settings, r, NOW + timedelta(minutes=122)) == 1
    assert [t for t, _, _ in r.sent][1] == "Traffic Cop: x.test is exposed."


def test_health_waits_out_a_blip_and_reports_the_fix(db):
    with get_sessionmaker()() as s, s.begin():
        s.add(HealthCheck(name="cloudflare", status="error", message="token rejected",
                          checked_at=NOW, problem_since=NOW - timedelta(minutes=10)))  # fmt: skip
    r = Recorder(db)
    assert round_(db, r) == 0
    assert round_(db, r, NOW + timedelta(minutes=25)) == 1
    assert r.sent[0][0] == "Traffic Cop: Cloudflare traffic needs attention"
    assert round_(db, r, NOW + timedelta(minutes=26)) == 0
    with get_sessionmaker()() as s, s.begin():
        row = s.get(HealthCheck, "cloudflare")
        row.status, row.message, row.problem_since = "ok", "pulling", None
    assert round_(db, r, NOW + timedelta(minutes=30)) == 1
    assert r.sent[-1][2] == "success"


def test_access_warnings_alert_as_exposure_events_not_health(db):
    """An admin UI open to the internet is sent once as an exposure event; the access
    check's standing warning isn't sent again as a health problem. Its errors are."""
    with get_sessionmaker()() as s, s.begin():
        s.add(HealthCheck(name="access", status="warning", message="Admin UIs open",
                          checked_at=NOW, problem_since=NOW - timedelta(hours=2)))  # fmt: skip
    r = Recorder(db)
    assert round_(db, r) == 0
    with get_sessionmaker()() as s, s.begin():
        s.get(HealthCheck, "access").status = "error"
    assert round_(db, r) == 1
    assert r.sent[0][0] == "Traffic Cop: The Cloudflare Access check needs attention"


def test_the_daily_digest(db, monkeypatch):
    local = NOW.astimezone()
    settings = settings_with(
        monkeypatch, notify_digest="true", digest_hour=str(min(local.hour + 1, 23))
    )
    with get_sessionmaker()() as s, s.begin():
        s.add(
            Request(
                zone_id="z", minute=NOW - timedelta(hours=1), ip="11.0.0.9", country="DE",
                host="app.test", path="/", method="GET", status=200, ua="", count=42,
                bytes_out=0, bytes_in=0, sample_interval=1, key=uuid.uuid4(),
            )
        )  # fmt: skip
    add_finding(alerted=NOW)
    r = Recorder(settings)
    later = local.replace(hour=23, minute=30)
    if local.hour < 23:
        assert round_(settings, r) == 0  # before the hour
    assert round_(settings, r, later) == 1
    title, body, level = r.sent[0]
    assert title.startswith("Traffic Cop: daily digest")
    assert "42 requests from 1 IP in" in body and "DE 42" in body and "11.0.0.9 (DE): 42" in body
    assert "[malicious] 11.0.0.1: sqlmap (+60)" in body and level == "warning"
    assert round_(settings, r, later + timedelta(minutes=10)) == 0  # once a day
    with get_sessionmaker()() as s:
        assert state.get(s, notify.DIGEST_STATE)["date"] == later.date().isoformat()


def test_the_api(db, monkeypatch):
    client = TestClient(create_app())
    status = client.get("/api/notify").json()
    assert status["configured"] is False and status["recent"] == []
    assert client.post("/api/notify/test").status_code == 409

    settings_with(monkeypatch, apprise_urls="json://localhost:9/", public_url="http://nas:8020")
    monkeypatch.setattr(notify.Notifier, "send", lambda self, *a: None)
    client = TestClient(create_app())
    assert client.post("/api/notify/test").json() == {"ok": True, "error": None}
    status = client.get("/api/notify").json()
    assert (status["configured"], status["links"], status["digest"]) == (True, True, False)
    assert [n["kind"] for n in status["recent"]] == ["test"]
    assert status["recent"][0]["body"].endswith("http://nas:8020/")
