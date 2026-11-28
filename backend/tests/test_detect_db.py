"""Detection against a real database: the findings lifecycle, the allowlist, the first-run
backfill, the findings API, and the AbuseIPDB ranking by score."""

import asyncio
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from tcop import state
from tcop.api.app import create_app
from tcop.cli import main
from tcop.config import get_settings
from tcop.db import get_sessionmaker
from tcop.db.models import Finding, HealthCheck, Hostname, Request
from tcop.detect import jobs
from tcop.intel import abuseipdb
from tcop.retention import purge

pytestmark = pytest.mark.db

NOW = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)
PROBER = "11.0.0.1"


@pytest.fixture
def db(db_env):
    main(["migrate"])
    with get_sessionmaker()() as s, s.begin():
        s.execute(
            text(
                "TRUNCATE blocklist, allowlist, findings, requests, security_events, app_state, "
                "health, hostnames, feeds, feed_entries, ip_intel"
            )
        )
        # Mark the backfill done, so tests start from the live window unless they say not to.
        state.put(s, jobs.STATE, {"last_run": NOW.isoformat()})
    return get_settings()


def settings_with(monkeypatch, **env):
    for k, v in env.items():
        monkeypatch.setenv(f"TCOP_{k.upper()}", v)
    get_settings.cache_clear()
    return get_settings()


def add(ip=PROBER, path="/", status=200, at=NOW - timedelta(hours=1), count=1, host="app.test",
        ua="Mozilla/5.0", country="US"):  # fmt: skip
    with get_sessionmaker()() as s, s.begin():
        s.add(
            Request(
                zone_id="z",
                minute=at,
                ip=ip,
                country=country,
                host=host,
                path=path,
                method="GET",
                status=status,
                ua=ua,
                count=count,
                bytes_out=0,
                bytes_in=0,
                sample_interval=1,
                key=uuid.uuid4(),
            )
        )


def run(settings, now=NOW):
    asyncio.run(jobs.run(settings, now))


def findings() -> dict[str, Finding]:
    with get_sessionmaker()() as s:
        return {f.subject: f for f in s.scalars(select(Finding))}


def check() -> HealthCheck:
    with get_sessionmaker()() as s:
        return s.get(HealthCheck, "detection")


def test_a_finding_opens_escalates_is_acknowledged_and_reopens(db):
    add(path="/.env")
    add(ip="11.0.0.2", path="/")  # an ordinary visitor
    run(db)
    f = findings()
    assert set(f) == {PROBER}
    assert (f[PROBER].status, f[PROBER].verdict, f[PROBER].score) == ("open", "suspicious", 40)
    assert f[PROBER].alerted_at is None and f[PROBER].evidence["rules"][0]["rule"] == "exploit_path"
    c = check()
    assert c.status == "ok" and c.message.startswith("1 open finding (0 malicious)")

    # Pretend it was alerted; then it probes more and turns malicious: alert again.
    with get_sessionmaker()() as s, s.begin():
        s.get(Finding, f[PROBER].id).alerted_at = NOW
    add(path="/.git/config", at=NOW + timedelta(minutes=5))
    add(path="/wp-login.php", at=NOW + timedelta(minutes=5))
    later = NOW + timedelta(minutes=10)
    run(db, later)
    f = findings()[PROBER]
    assert (f.verdict, f.score, f.alerted_at) == ("malicious", 105, None)
    assert f.last_seen == NOW + timedelta(minutes=5)

    # Acknowledged: the same traffic doesn't reopen it.
    client = TestClient(create_app())
    assert client.post(f"/api/findings/{f.id}/ack").json()["status"] == "acknowledged"
    with get_sessionmaker()() as s, s.begin():  # acked "now" in the API; move it to `later`
        s.get(Finding, f.id).acked_at = later
    run(db, later + timedelta(minutes=5))
    assert findings()[PROBER].status == "acknowledged"

    # One ordinary request after the acknowledgement: seen, but it doesn't score.
    add(at=later + timedelta(minutes=10))
    run(db, later + timedelta(minutes=15))
    f = findings()[PROBER]
    assert f.status == "acknowledged" and f.last_seen == later + timedelta(minutes=10)

    # It comes back probing: reopened, scored on the new traffic only.
    add(path="/.env", at=later + timedelta(minutes=20))
    run(db, later + timedelta(minutes=25))
    f = findings()[PROBER]
    assert (f.status, f.reopened, f.score, f.acked_at) == ("open", 1, 40, None)


def test_allowlisted_and_home_ips_are_never_scored(db, monkeypatch):
    with get_sessionmaker()() as s, s.begin():
        state.put(s, "wan", {"ip": "11.0.0.9"})
    for ip in ("11.0.0.9", "11.0.1.5", PROBER):
        add(ip=ip, path="/.env", ua="sqlmap/1.8")
    run(settings_with(monkeypatch, allow_ips="11.0.1.0/24"))
    assert set(findings()) == {PROBER}


def test_first_run_backfills_past_days_as_already_alerted(db):
    with get_sessionmaker()() as s, s.begin():
        s.execute(text("DELETE FROM app_state"))
    add(ip="11.0.0.5", path="/.env", at=NOW - timedelta(days=5))
    add(path="/.env")
    run(db)
    f = findings()
    assert set(f) == {PROBER, "11.0.0.5"}
    assert f["11.0.0.5"].alerted_at is not None  # history: no alert for it
    assert f[PROBER].alerted_at is None
    # Only once.
    with get_sessionmaker()() as s, s.begin():
        s.execute(text("TRUNCATE findings"))
    run(db, NOW + timedelta(minutes=5))
    assert set(findings()) == {PROBER}


def test_unknown_host_uses_the_ingress_inventory(db):
    with get_sessionmaker()() as s, s.begin():
        s.add(
            Hostname(
                hostname="app.test",
                path="",
                in_ingress=True,
                in_dns=True,
                first_seen=NOW,
                last_seen=NOW,
                active=True,
            )
        )
    add(host="old.test", ua="")  # unknown host (20) + no user agent (10) + Cloudflare block
    with get_sessionmaker()() as s, s.begin():
        s.execute(
            text(
                "INSERT INTO security_events (zone_id, at, ray_id, ip, host, path, method, "
                "action, source, ua) VALUES ('z', :at, 'r1', :ip, 'old.test', '/', 'GET', "
                "'block', 'waf', '')"
            ),
            {"at": NOW - timedelta(hours=1), "ip": PROBER},
        )
    run(db)
    f = findings()[PROBER]
    assert f.score == 40
    assert [r["rule"] for r in f.evidence["rules"]] == ["unknown_host", "scanner_ua", "cf_blocked"]


def test_bad_settings_are_a_health_error(db, monkeypatch):
    run(settings_with(monkeypatch, rule_weights="nope=1"))
    c = check()
    assert c.status == "error" and "unknown rule 'nope'" in c.message


def test_findings_api(db):
    add(path="/.env")
    add(ip="11.0.0.3", path="/.git/HEAD", ua="sqlmap/1.8")
    run(db)
    client = TestClient(create_app())
    body = client.get("/api/findings").json()
    assert body["total"] == 2
    by_ip = {i["subject"]: i for i in body["items"]}
    assert by_ip["11.0.0.3"]["verdict"] == "malicious"
    assert by_ip["11.0.0.3"]["rules"] == ["scanner_ua", "exploit_path"]
    assert by_ip[PROBER]["summary"].startswith("Probed for dotenv")

    assert client.get("/api/findings?verdict=malicious").json()["total"] == 1
    assert client.get("/api/findings?q=0.0.3").json()["items"][0]["subject"] == "11.0.0.3"
    assert client.get("/api/findings?status=acknowledged").json()["total"] == 0
    assert client.get("/api/findings?verdict=bogus").status_code == 422

    detail = client.get(f"/api/findings/{by_ip[PROBER]['id']}").json()
    assert detail["evidence"]["rules"][0]["details"]["paths"] == ["/.env"]
    assert [r["path"] for r in detail["requests"]] == ["/.env"]
    assert client.get("/api/findings/999999").status_code == 404


def test_abuseipdb_looks_up_the_highest_scores_first(db):
    for ip, path in (("11.0.0.7", "/.env"), ("11.0.0.8", "/"), (PROBER, "/.git/HEAD")):
        add(ip=ip, path=path, at=NOW - timedelta(minutes=30))
    add(ip=PROBER, path="/wp-login.php", at=NOW - timedelta(minutes=30))
    run(db)
    with get_sessionmaker()() as s:
        assert abuseipdb.candidates(s, NOW, 10) == [PROBER, "11.0.0.7"]


def test_retention_deletes_findings_not_seen_for_a_year(db):
    add(path="/.env")
    run(db)
    assert purge(db, NOW + timedelta(days=300))["findings"] == 0
    assert purge(db, NOW + timedelta(days=400))["findings"] == 1
