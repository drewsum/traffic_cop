"""Ingest, retention and status against a real database (respx stands in for Cloudflare)."""

import asyncio
from datetime import UTC, datetime, timedelta

import pytest
import respx
from cf_helpers import fixture, graphql_responder
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text

from tcop.api.app import create_app
from tcop.cli import main
from tcop.cloudflare import API, Cloudflare, Zone
from tcop.config import get_settings
from tcop.db import get_sessionmaker
from tcop.db.models import HealthCheck, Request, SecurityEvent, SyncCursor
from tcop.ingest import sync
from tcop.ingest.cloudflare import parse_request_groups
from tcop.retention import delete_before, purge

pytestmark = pytest.mark.db

# Just after the fixture's newest request (2026-11-28T04:22Z).
NOW = datetime(2026, 11, 28, 7, 0, 30, tzinfo=UTC)
ZONE = Zone("00000000000000000000000000000001", "example.com", "Free Website")


@pytest.fixture
def db(db_env, monkeypatch):
    main(["migrate"])
    with get_sessionmaker()() as s, s.begin():
        s.execute(text("TRUNCATE requests, security_events, sync_cursor, health, findings"))
    # One day of retention: the fixture's whole span, in four 6-hour chunks.
    monkeypatch.setenv("TCOP_RETENTION_DAYS", "1")
    get_settings.cache_clear()
    return get_settings()


def count(model) -> int:
    with get_sessionmaker()() as s:
        return s.scalar(select(func.count()).select_from(model))


def expected_requests() -> int:
    groups = fixture("graphql_requests.json")["data"]["viewer"]["zones"][0][
        "httpRequestsAdaptiveGroups"
    ]
    return len(parse_request_groups(groups, ZONE.id))


def sync_once(settings, now=NOW):
    async def go():
        async with Cloudflare("t") as cf:
            return await sync.sync_zone(cf, ZONE, settings, now)

    return asyncio.run(go())


@respx.mock
def test_syncing_the_same_windows_again_leaves_the_same_rows(db):
    respx.post(f"{API}/graphql").mock(side_effect=graphql_responder())
    result = sync_once(db)
    assert result.windows == {"http_requests": 4, "security_events": 4}
    assert count(Request) == expected_requests()
    assert count(SecurityEvent) == 2
    with get_sessionmaker()() as s:
        cursors = s.scalars(select(SyncCursor.synced_until)).all()
    assert cursors == [NOW.replace(second=0)] * 2

    # Another zone's rows in the same minutes are never touched by this zone's sync.
    with get_sessionmaker()() as s, s.begin():
        s.add(
            Request(
                zone_id="other",
                minute=datetime(2026, 11, 28, 1, 0, tzinfo=UTC),
                ip="198.51.100.1",
                host="x.example.org",
                path="/",
                method="GET",
                status=200,
                ua="",
                count=1,
                bytes_out=1,
                bytes_in=1,
                sample_interval=1,
                key="00000000-0000-0000-0000-000000000001",
            )
        )

    # From scratch again (cursor gone), then the regular overlapping poll.
    with get_sessionmaker()() as s, s.begin():
        s.execute(text("DELETE FROM sync_cursor"))
    sync_once(db)
    sync_once(db, NOW + timedelta(minutes=5))
    assert count(Request) == expected_requests() + 1
    assert count(SecurityEvent) == 2


@respx.mock
def test_the_job_records_health(db, monkeypatch):
    monkeypatch.setenv("TCOP_CF_API_TOKEN", "t")
    get_settings.cache_clear()
    respx.get(f"{API}/zones").respond(json=fixture("zones.json"))
    respx.post(f"{API}/graphql").mock(side_effect=graphql_responder())
    asyncio.run(sync.run(get_settings(), NOW))
    with get_sessionmaker()() as s:
        check = s.get(HealthCheck, "cloudflare")
    assert check.status == "ok" and "example.com" in check.message
    assert check.details["newest_request"].startswith("2026-11-28T04:22")

    # A day of silence later: a warning.
    asyncio.run(sync.run(get_settings(), NOW + timedelta(days=2)))
    with get_sessionmaker()() as s:
        assert s.get(HealthCheck, "cloudflare").status == "warning"


@respx.mock
def test_a_rejected_token_is_an_error_and_no_token_is_disabled(db, monkeypatch):
    asyncio.run(sync.run(get_settings(), NOW))
    with get_sessionmaker()() as s:
        assert s.get(HealthCheck, "cloudflare").status == "disabled"

    monkeypatch.setenv("TCOP_CF_API_TOKEN", "bad")
    get_settings.cache_clear()
    bad = fixture("graphql_bad_token.json")
    respx.get(f"{API}/zones").respond(bad["status"], json=bad["body"])
    asyncio.run(sync.run(get_settings(), NOW))
    with get_sessionmaker()() as s:
        check = s.get(HealthCheck, "cloudflare")
    assert check.status == "error" and "rejected the API token" in check.message


def test_retention_deletes_only_rows_past_the_cutoff(db):
    old, new = datetime(2026, 10, 1, tzinfo=UTC), datetime(2026, 11, 27, tzinfo=UTC)
    with get_sessionmaker()() as s, s.begin():
        for i, minute in enumerate([old] * 5 + [new] * 2):
            s.add(
                Request(
                    zone_id="z",
                    minute=minute,
                    ip="203.0.113.1",
                    host="h",
                    path=f"/{i}",
                    method="GET",
                    status=200,
                    ua="",
                    count=1,
                    bytes_out=0,
                    bytes_in=0,
                    sample_interval=1,
                    key=f"00000000-0000-0000-0000-{i:012d}",
                )
            )
    assert delete_before("requests", "minute", datetime(2026, 11, 1, tzinfo=UTC), batch=2) == 5
    assert count(Request) == 2
    assert purge(get_settings(), datetime(2026, 11, 29, tzinfo=UTC)) == {
        "requests": 2,
        "security_events": 0,
        "lan_flows": 0,
        "exposure_events": 0,
        "findings": 0,
        "notifications": 0,
        "lan_devices": 0,
        "ip_intel": 0,
    }


def test_status_lists_health_checks(db):
    from tcop import health

    health.record("cloudflare", "warning", "rate limited")
    rows = TestClient(create_app()).get("/api/status").json()
    assert [(r["name"], r["status"]) for r in rows] == [("cloudflare", "warning")]
    assert rows[0]["problem_since"] is not None
