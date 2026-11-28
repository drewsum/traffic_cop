"""The threat intel jobs against a real database (respx stands in for the feeds and
AbuseIPDB; GeoIP "databases" are JSON files read by a fake reader)."""

import asyncio
import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from tcop.api.app import create_app
from tcop.cli import main
from tcop.config import get_settings
from tcop.db import get_sessionmaker
from tcop.db.models import Feed, FeedEntry, HealthCheck, IpIntel, Request, SecurityEvent
from tcop.intel import abuseipdb, feeds, geoip, jobs
from tcop.retention import purge

pytestmark = pytest.mark.db

FIXTURES = Path(__file__).parent / "fixtures" / "feeds"
NOW = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)
LIST = "https://x.test/list.txt"
TOR = "https://x.test/tor.txt"


@pytest.fixture
def db(db_env, monkeypatch):
    main(["migrate"])
    with get_sessionmaker()() as s, s.begin():
        s.execute(
            text(
                "TRUNCATE feeds, feed_entries, ip_intel, requests, security_events, app_state, "
                "findings, health"
            )
        )
    monkeypatch.setenv("TCOP_INTEL_FEEDS", "none")
    monkeypatch.setenv("TCOP_INTEL_EXTRA_FEEDS", f"mine={LIST}")
    get_settings.cache_clear()
    return get_settings()


def settings_with(monkeypatch, **env):
    for k, v in env.items():
        monkeypatch.setenv(f"TCOP_{k.upper()}", v)
    get_settings.cache_clear()
    return get_settings()


def check(name) -> HealthCheck:
    with get_sessionmaker()() as s:
        return s.get(HealthCheck, name)


def add_requests(*rows, minute=NOW - timedelta(minutes=5)):
    """rows: (ip, count[, country])"""
    with get_sessionmaker()() as s, s.begin():
        for ip, n, *country in rows:
            s.add(
                Request(
                    zone_id="z",
                    minute=minute,
                    ip=ip,
                    country=country[0] if country else "US",
                    host="app.example.com",
                    path="/",
                    method="GET",
                    status=200,
                    ua="",
                    count=n,
                    bytes_out=0,
                    bytes_in=0,
                    sample_interval=1,
                    key=uuid.uuid4(),
                )
            )


# --- feeds ------------------------------------------------------------------------------


def run_feeds(settings, now=NOW):
    asyncio.run(jobs.run_feeds(settings, now))


@respx.mock
def test_feeds_are_stored_and_matched_by_network(db, monkeypatch):
    route = respx.get(LIST).respond(text=(FIXTURES / "netset.txt").read_text())
    run_feeds(db)
    with get_sessionmaker()() as s:
        assert s.get(Feed, "mine").entries == 6
        hits = feeds.hits(s, ["11.1.1.77", "11.3.3.3", "2a0f:f000::1", "192.168.1.5", "8.8.8.8"])
    assert set(hits) == {"11.1.1.77", "11.3.3.3", "2a0f:f000::1"}  # not the LAN, not others
    assert hits["11.1.1.77"] == [feeds.Hit("mine", "malicious")]
    assert check("feeds").status == "ok" and "6 networks on 1 feeds" in check("feeds").message

    # An hour later it isn't due; a day later it is.
    run_feeds(db, NOW + timedelta(hours=1))
    assert route.call_count == 1
    run_feeds(db, NOW + timedelta(days=1))
    assert route.call_count == 2


@respx.mock
def test_a_failed_download_keeps_the_last_list(db):
    route = respx.get(LIST).respond(text="11.3.3.3\n")
    run_feeds(db)
    route.respond(500)
    later = NOW + timedelta(days=1)
    run_feeds(db, later)
    with get_sessionmaker()() as s:
        row = s.get(Feed, "mine")
        assert row.entries == 1 and row.error.endswith("HTTP 500") and row.ok_at == NOW
        assert "11.3.3.3" in feeds.hits(s, ["11.3.3.3"])
    c = check("feeds")
    assert c.status == "warning" and "keeping the list from 2026-11-28" in c.message

    # Retried an hour later, not sooner.
    run_feeds(db, later + timedelta(minutes=30))
    assert route.call_count == 2
    route.respond(text="11.4.4.4\n")
    run_feeds(db, later + timedelta(hours=1))
    with get_sessionmaker()() as s:
        assert s.get(Feed, "mine").error is None
        assert list(feeds.hits(s, ["11.3.3.3", "11.4.4.4"])) == ["11.4.4.4"]
    assert check("feeds").status == "ok"


@respx.mock
def test_tor_is_its_own_kind_and_dropped_feeds_are_deleted(db, monkeypatch):
    respx.get(LIST).respond(text="11.3.3.3\n")
    respx.get(TOR).respond(text="11.3.3.3\n11.9.9.9\n")
    run_feeds(settings_with(monkeypatch, intel_extra_feeds=f"mine={LIST}"))
    monkeypatch.setattr(
        feeds, "BUILTIN", {"tor_exits": feeds.FeedDef("tor_exits", feeds.TOR, (TOR,))}
    )
    s2 = settings_with(monkeypatch, intel_feeds="tor_exits", intel_extra_feeds="")
    run_feeds(s2)
    with get_sessionmaker()() as s:
        assert [f.name for f in s.scalars(select(Feed))] == ["tor_exits"]
        assert {e.feed for e in s.scalars(select(FeedEntry))} == {"tor_exits"}
        assert feeds.hits(s, ["11.9.9.9"])["11.9.9.9"] == [feeds.Hit("tor_exits", "tor")]

    run_feeds(settings_with(monkeypatch, intel_feeds="nope"))
    assert check("feeds").status == "error" and "unknown feed" in check("feeds").message
    run_feeds(settings_with(monkeypatch, intel_feeds="none"))
    assert check("feeds").status == "disabled"


# --- GeoIP ------------------------------------------------------------------------------


@pytest.fixture
def geo(db, monkeypatch, tmp_path):
    """Installed fake databases (JSON read by a fake reader), as of this month."""

    class Reader:
        def __init__(self, path):
            self.records = json.loads(Path(path).read_text())

        def get(self, ip):
            return self.records.get(ip)

        def close(self):
            pass

    monkeypatch.setattr(geoip.maxminddb, "open_database", Reader)
    monkeypatch.setattr(jobs, "_open", None)
    (tmp_path / "country.mmdb").write_text(
        json.dumps({"11.3.3.3": {"country": {"iso_code": "DE"}}})
    )
    (tmp_path / "asn.mmdb").write_text(
        json.dumps(
            {
                "11.3.3.3": {
                    "autonomous_system_number": 64500,
                    "autonomous_system_organization": "Example Hosting",
                },
                "11.4.4.4": {"autonomous_system_number": 64501},
            }
        )
    )
    (tmp_path / "meta.json").write_text(
        json.dumps({"source": "dbip", "version": "2026-11", "downloaded_at": NOW.isoformat()})
    )
    return settings_with(monkeypatch, geoip_dir=str(tmp_path))


def test_geoip_fills_in_each_requests_network(geo):
    add_requests(("11.3.3.3", 5, "XX"), ("11.3.3.3", 2, "FR"), ("11.4.4.4", 1), ("11.5.5.5", 1))
    asyncio.run(jobs.run_geoip(geo, NOW))
    with get_sessionmaker()() as s:
        got = sorted((str(r.ip), r.country, r.asn, r.asn_org) for r in s.scalars(select(Request)))
        assert got == [
            ("11.3.3.3", "DE", 64500, "Example Hosting"),  # Cloudflare's XX: GeoIP's country
            ("11.3.3.3", "FR", 64500, "Example Hosting"),  # Cloudflare's country stays
            ("11.4.4.4", "US", 64501, None),
            ("11.5.5.5", "US", None, None),  # in no database
        ]
        assert s.get(IpIntel, "11.3.3.3").country == "DE"
        assert s.get(IpIntel, "11.5.5.5").geo_at == NOW
    c = check("geoip")
    assert c.status == "ok" and "DB-IP Lite 2026-11" in c.message

    # New requests from a known IP are filled from the cache; nothing is looked up again.
    add_requests(("11.3.3.3", 1), minute=NOW)
    lookups = []
    real = jobs._open[1].lookup
    monkeypatch_lookup = lambda ip: lookups.append(ip) or real(ip)  # noqa: E731
    jobs._open[1].lookup = monkeypatch_lookup
    asyncio.run(jobs.run_geoip(geo, NOW + timedelta(minutes=5)))
    assert lookups == []
    with get_sessionmaker()() as s:
        assert s.scalar(text("SELECT count(*) FROM requests WHERE asn = 64500")) == 3


def test_no_geoip_database_is_a_warning(db, monkeypatch, tmp_path):
    def fail(url, dest, timeout):
        raise OSError("network unreachable")

    monkeypatch.setattr(geoip, "_fetch", fail)
    monkeypatch.setattr(jobs, "_open", None)
    s = settings_with(monkeypatch, geoip_dir=str(tmp_path))
    asyncio.run(jobs.run_geoip(s, NOW))
    c = check("geoip")
    assert c.status == "warning" and "network unreachable" in c.message
    # Not retried within the hour, and the error is still reported.
    monkeypatch.setattr(geoip, "_fetch", lambda *a: pytest.fail("retried too soon"))
    asyncio.run(jobs.run_geoip(s, NOW + timedelta(minutes=5)))
    assert "network unreachable" in check("geoip").message


# --- AbuseIPDB --------------------------------------------------------------------------


def report(score):
    return {"data": {"abuseConfidenceScore": score, "totalReports": score, "isTor": False}}


@pytest.fixture
def abuse(db, monkeypatch):
    """Five visitors: two on the feed (one far busier), one Cloudflare blocked, two clean."""
    with get_sessionmaker()() as s, s.begin():
        feeds.store(s, feeds.FeedDef("mine", "malicious", (LIST,)), ["11.1.1.0/24"], NOW)
        feeds.store(s, feeds.FeedDef("tor", "tor", (TOR,)), ["11.7.7.7/32"], NOW)
        s.add(
            SecurityEvent(
                zone_id="z",
                at=NOW - timedelta(hours=1),
                ray_id="ray1",
                ip="11.2.2.2",
                host="app.example.com",
                path="/wp-login.php",
                method="POST",
                action="block",
                source="firewallCustom",
                ua="",
            )
        )
    add_requests(("11.1.1.1", 3), ("11.1.1.2", 300), ("11.5.5.5", 1000), ("11.7.7.7", 9))
    add_requests(("11.1.1.3", 50), minute=NOW - timedelta(days=2))  # too long ago
    return settings_with(monkeypatch, abuseipdb_api_key="k", abuseipdb_daily_limit="2")


def run_abuse(settings, now=NOW):
    asyncio.run(jobs.run_abuseipdb(settings, now))


@respx.mock
def test_abuseipdb_looks_up_the_worst_first_within_the_budget(abuse, monkeypatch):
    looked = []

    def answer(request):
        looked.append(request.url.params["ipAddress"])
        return httpx.Response(200, json=report(90))

    respx.get(abuseipdb.CHECK_URL).mock(side_effect=answer)
    run_abuse(abuse)
    # Feed hits first (busiest first), then the blocked IP; budget 2 stops there.
    assert looked == ["11.1.1.2", "11.1.1.1"]
    c = check("abuseipdb")
    assert c.status == "ok" and "2 of 2 lookups used today. More tomorrow" in c.message

    # The budget survives a restart; the next UTC day it starts over, skipping cached IPs.
    run_abuse(abuse, NOW + timedelta(hours=1))
    assert len(looked) == 2
    tomorrow = datetime(2026, 11, 29, 0, 30, tzinfo=UTC)
    add_requests(("11.1.1.2", 1), minute=tomorrow)
    run_abuse(abuse, tomorrow)
    assert looked[2:] == ["11.2.2.2"]  # still within a day of its block
    with get_sessionmaker()() as s:
        row = s.get(IpIntel, "11.1.1.2")
        assert row.abuse_score == 90 and row.abuse_checked_at == NOW
        assert abuseipdb.load_budget(s, tomorrow).used == 1


@respx.mock
def test_a_429_pauses_lookups(abuse):
    route = respx.get(abuseipdb.CHECK_URL).respond(429, headers={"Retry-After": "3600"})
    run_abuse(abuse)
    c = check("abuseipdb")
    assert c.status == "warning" and "rate limiting" in c.message
    route.respond(json=report(10))
    run_abuse(abuse, NOW + timedelta(minutes=30))
    assert route.call_count == 1
    run_abuse(abuse, NOW + timedelta(hours=1))
    assert route.call_count == 3


@respx.mock
def test_a_rejected_key_is_an_error_and_no_key_is_disabled(abuse, monkeypatch):
    respx.get(abuseipdb.CHECK_URL).respond(401)
    run_abuse(abuse)
    assert check("abuseipdb").status == "error"
    monkeypatch.delenv("TCOP_ABUSEIPDB_API_KEY")
    get_settings.cache_clear()
    run_abuse(get_settings())
    assert check("abuseipdb").status == "disabled"


# --- API and retention ------------------------------------------------------------------


@respx.mock
def test_intel_api(abuse):
    respx.get(abuseipdb.CHECK_URL).respond(
        json={
            "data": {
                "abuseConfidenceScore": 97,
                "totalReports": 412,
                "numDistinctUsers": 88,
                "isp": "Example Hosting",
                "usageType": "Data Center/Web Hosting/Transit",
            }
        }
    )
    run_abuse(abuse)
    client = TestClient(create_app())
    body = client.get("/api/intel").json()
    assert [f["name"] for f in body["feeds"]] == ["mine", "tor"]
    assert body["abuseipdb"]["enabled"] and body["abuseipdb"]["daily_limit"] == 2
    with get_sessionmaker()() as s:  # the API counts against the real clock's day
        assert body["abuseipdb"]["used_today"] == abuseipdb.load_budget(s, datetime.now(UTC)).used

    ip = client.get("/api/ip/11.1.1.2").json()
    assert ip["feeds"] == ["mine"] and ip["tor"] is False and ip["requests"] == 300
    assert ip["abuse"]["score"] == 97 and ip["abuse"]["isp"] == "Example Hosting"
    assert ip["hosts"] == [{"host": "app.example.com", "requests": 300}]
    tor = client.get("/api/ip/11.7.7.7").json()
    assert tor["tor"] is True and tor["feeds"] == [] and tor["abuse"] is None
    assert client.get("/api/ip/2.2.2.2.2").status_code == 422


def test_retention_forgets_ips_not_seen_for_a_year(db):
    old, recent = NOW - timedelta(days=400), NOW - timedelta(days=3)
    with get_sessionmaker()() as s, s.begin():
        s.add(IpIntel(ip="11.1.1.1", geo_at=old))
        s.add(IpIntel(ip="11.1.1.2", geo_at=old, abuse_checked_at=recent))
        s.add(IpIntel(ip="11.1.1.3", geo_at=recent))
    assert purge(get_settings(), NOW)["ip_intel"] == 1
    with get_sessionmaker()() as s:
        assert {str(r.ip) for r in s.scalars(select(IpIntel))} == {"11.1.1.2", "11.1.1.3"}
