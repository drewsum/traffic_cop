"""The blocklist against a real database: auto entries from findings and their expiry, the
allowlist winning, the API, the feed, the Cloudflare sync's status, and detection skipping
allowlisted IPs."""

import asyncio
from datetime import UTC, datetime, timedelta

import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from tcop import state
from tcop.api import blocklist as blocklist_api
from tcop.api.app import create_app
from tcop.blocklist import jobs
from tcop.cli import main
from tcop.config import get_settings
from tcop.db import get_sessionmaker
from tcop.db.models import BlockEntry, Finding, HealthCheck, IpIntel
from tcop.detect import jobs as detect

pytestmark = pytest.mark.db

NOW = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)
BAD = "11.0.0.1"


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
        state.put(s, detect.STATE, {"last_run": NOW.isoformat()})
    blocklist_api._feed_failures.clear("testclient")
    return get_settings()


def settings_with(monkeypatch, **env):
    for k, v in env.items():
        monkeypatch.setenv(f"TCOP_{k.upper()}", v)
    get_settings.cache_clear()
    return get_settings()


def finding(ip=BAD, verdict="malicious", last_seen=NOW - timedelta(hours=1), updated=None):
    with get_sessionmaker()() as s, s.begin():
        f = Finding(
            kind="ip",
            subject=ip,
            status="open",
            verdict=verdict,
            score=120 if verdict == "malicious" else 50,
            evidence={"rules": [{"rule": "scanner_ua", "summary": "sqlmap user agent"}]},
            opened_at=last_seen,
            first_seen=last_seen,
            last_seen=last_seen,
            updated_at=updated or last_seen,
            reopened=0,
        )
        s.add(f)
        s.flush()
        return f.id


def run(settings, now=NOW):
    asyncio.run(jobs.run(settings, now))


def entries() -> dict[str, BlockEntry]:
    with get_sessionmaker()() as s:
        return {str(b.network).removesuffix("/32"): b for b in s.scalars(select(BlockEntry))}


def check(name="blocklist") -> HealthCheck:
    with get_sessionmaker()() as s:
        return s.get(HealthCheck, name)


def test_malicious_ips_are_blocked_until_they_expire(db):
    fid = finding()
    finding(ip="11.0.0.2", verdict="suspicious")  # not blocked
    finding(ip="11.0.0.3", last_seen=NOW - timedelta(days=40))  # already past the TTL
    run(db)
    e = entries()
    assert set(e) == {BAD}
    assert e[BAD].source == "auto" and e[BAD].finding_id == fid
    assert e[BAD].expires_at == NOW - timedelta(hours=1) + timedelta(days=30)
    assert "sqlmap user agent" in e[BAD].reason
    assert check().message == "1 entry blocklisted (1 automatic, 0 manual)."

    # Seen again later: the expiry moves.
    with get_sessionmaker()() as s, s.begin():
        s.get(Finding, fid).last_seen = NOW + timedelta(days=10)
    run(db, NOW + timedelta(days=10))
    assert entries()[BAD].expires_at == NOW + timedelta(days=40)

    # Not seen for the TTL: gone.
    run(db, NOW + timedelta(days=41))
    assert entries() == {}


def test_confident_suspicious_ips_are_blocked_too(db, monkeypatch):
    with get_sessionmaker()() as s, s.begin():
        for ip, score in (("11.0.0.2", 80), ("11.0.0.3", 79), ("11.0.0.4", 100)):
            s.add(IpIntel(ip=ip, abuse_score=score))
    finding(ip="11.0.0.2", verdict="suspicious")  # exactly 80: blocked
    finding(ip="11.0.0.3", verdict="suspicious")  # 79: flagged only
    finding(ip="11.0.0.4", verdict="suspicious")  # 100: blocked
    finding(ip="11.0.0.5", verdict="suspicious")  # no AbuseIPDB record: flagged only
    run(db)
    e = entries()
    assert set(e) == {"11.0.0.2", "11.0.0.4"}
    assert e["11.0.0.2"].reason.startswith("Suspicious finding")

    settings = settings_with(monkeypatch, block_min_abuse_score="0")  # turned off
    with get_sessionmaker()() as s, s.begin():
        s.execute(text("TRUNCATE blocklist"))
    run(settings)
    assert entries() == {}


def test_a_removed_auto_entry_stays_off_until_it_scores_again(db, monkeypatch):
    fid = finding()
    run(db)
    client = TestClient(create_app())
    entry_id = entries()[BAD].id
    assert client.delete(f"/api/blocklist/{entry_id}").status_code == 204
    assert client.get("/api/blocklist").json()["entries"] == []
    run(db, NOW + timedelta(minutes=5))
    assert entries()[BAD].removed_at is not None  # still off

    with get_sessionmaker()() as s, s.begin():  # it reopened and scored again
        s.get(Finding, fid).updated_at = datetime.now(UTC) + timedelta(minutes=1)
    run(db, NOW + timedelta(minutes=10))
    assert entries()[BAD].removed_at is None


def test_manual_entries_and_the_allowlist_through_the_api(db, monkeypatch):
    settings_with(monkeypatch, allow_ips="12.0.0.0/24")
    with get_sessionmaker()() as s, s.begin():
        state.put(s, "wan", {"ip": "13.0.0.1"})
    client = TestClient(create_app())

    assert client.post("/api/blocklist", json={"network": "192.168.0.5"}).status_code == 422
    assert client.post("/api/blocklist", json={"network": "11.0.0.0/7"}).status_code == 422
    r = client.post("/api/blocklist", json={"network": "11.0.1.9/30", "reason": " scanner "})
    assert r.status_code == 200
    assert r.json() | {"id": 0} == r.json() | {
        "id": 0,
        "network": "11.0.1.8/30",
        "source": "manual",
        "reason": "scanner",
        "expires_at": None,
        "allowed": False,
    }
    client.post("/api/blocklist", json={"network": "12.0.0.7", "expires_days": 1})

    # An auto entry made manual by adding it by hand: it no longer expires.
    finding()
    run(get_settings())
    client.post("/api/blocklist", json={"network": BAD, "reason": "keep it"})
    assert (entries()[BAD].source, entries()[BAD].expires_at) == ("manual", None)

    r = client.post("/api/allowlist", json={"network": "11.0.1.9", "note": "a friend"})
    assert r.json() == {"id": r.json()["id"], "network": "11.0.1.9", "source": "list",
                        "note": "a friend"}  # fmt: skip
    allow = client.get("/api/allowlist").json()
    assert [(a["network"], a["source"]) for a in allow] == [
        ("11.0.1.9", "list"),
        ("12.0.0.0/24", "settings"),
        ("13.0.0.1", "wan"),
    ]
    body = client.get("/api/blocklist").json()
    flags = {x["network"]: x["allowed"] for x in body["entries"]}
    assert flags == {"11.0.0.1": False, "11.0.1.8/30": True, "12.0.0.7": True}
    # Published: 11.0.0.1, and the /30 without 11.0.1.9 (.8 and .10/31).
    assert body["published"] == 3 and body["feed_enabled"] is False
    assert body["sync"]["enabled"] is False and body["sync"]["at"] is None

    # Removing the allowlist entry; removing a manual entry deletes it.
    assert client.delete(f"/api/allowlist/{r.json()['id']}").status_code == 204
    assert client.get("/api/blocklist").json()["published"] == 2
    manual_id = entries()["12.0.0.7"].id
    assert client.delete(f"/api/blocklist/{manual_id}").status_code == 204
    assert "12.0.0.7" not in entries()
    assert client.delete(f"/api/blocklist/{manual_id}").status_code == 404


def test_the_feed(db, monkeypatch):
    client = TestClient(create_app())
    assert client.get("/feed/blocklist.txt?token=x").status_code == 404  # off without a token

    settings_with(monkeypatch, feed_token="a-long-feed-token-0123", admin_password="pw")
    client = TestClient(create_app())
    finding()
    finding(ip="2a01:4f8::1")
    run(get_settings())
    assert client.get("/feed/blocklist.txt").status_code == 401
    assert client.get("/feed/blocklist.txt?token=wrong").status_code == 401
    r = client.get("/feed/blocklist.txt?token=a-long-feed-token-0123")
    assert r.status_code == 200 and r.text == "11.0.0.1\n2a01:4f8::1\n"
    assert r.headers["content-type"].startswith("text/plain")
    bearer = {"Authorization": "Bearer a-long-feed-token-0123"}
    r = client.get("/feed/blocklist.txt", headers=bearer)
    assert r.text.startswith("11.0.0.1\n")
    assert client.get("/api/blocklist").status_code == 401  # the API still needs the login

    for _ in range(10):  # too many bad tokens: locked out for a while
        client.get("/feed/blocklist.txt?token=wrong")
    assert client.get("/feed/blocklist.txt?token=a-long-feed-token-0123").status_code == 429


def test_detection_skips_allowlisted_ips(db):
    from test_detect_db import add, findings

    with get_sessionmaker()() as s, s.begin():
        s.execute(text("INSERT INTO allowlist (network, note, created_at) VALUES "
                       "('11.0.5.0/24', '', now())"))  # fmt: skip
    add(ip="11.0.5.5", path="/.env", ua="sqlmap/1.8")
    add(ip=BAD, path="/.env", ua="sqlmap/1.8")
    asyncio.run(detect.run(get_settings(), NOW))
    assert set(findings()) == {BAD}


@respx.mock
def test_sync_status_is_recorded(db, monkeypatch):
    from test_blocklist import LIST, FakeList

    settings = settings_with(
        monkeypatch, cf_block_list_id=LIST, cf_api_token="t", cf_account_id="acct",
        cf_block_list_max="2",
    )  # fmt: skip
    fake = FakeList([{"id": "x", "ip": "13.0.0.1", "comment": "added by hand"}])
    fake.mock()
    finding()
    finding(ip="11.0.0.2")
    fake.instant = True
    run(settings)
    assert len(fake.posted) == 1 and len(fake.posted[0]) == 1  # room for one besides "x"
    c = check("block_sync")
    assert c.status == "warning" and "1 left out" in c.message
    sync = TestClient(create_app()).get("/api/blocklist").json()["sync"]
    assert sync | {"at": None} == {
        "enabled": True, "at": None, "ok": True, "error": None, "list_name": "traffic_cop_block",
        "items": 1, "added": 1, "removed": 0, "dropped": 1,
    }  # fmt: skip


def test_sync_needs_the_account(db, monkeypatch):
    run(settings_with(monkeypatch, cf_block_list_id="list1"))
    c = check("block_sync")
    assert c.status == "error" and "TCOP_CF_ACCOUNT_ID" in c.message
