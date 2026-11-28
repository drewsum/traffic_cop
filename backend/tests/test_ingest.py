"""Turning Cloudflare analytics into rows, and planning which windows to ask for."""

import asyncio
import json
from datetime import UTC, datetime, timedelta

import httpx
import respx
from cf_helpers import fixture, no_sleep

from tcop.cloudflare import API, Cloudflare
from tcop.ingest.cloudflare import (
    MAX_PATH,
    Window,
    bucket_key,
    fetch_requests,
    normalize_host,
    parse_request_groups,
    parse_security_events,
)
from tcop.ingest.sync import CHUNK, OVERLAP, plan_windows

NOW = datetime(2026, 11, 28, 7, 0, 30, tzinfo=UTC)
MINUTE = NOW.replace(second=0)


def groups_from(name: str) -> list[dict]:
    return fixture(name)["data"]["viewer"]["zones"][0]["httpRequestsAdaptiveGroups"]


def group(host="a.example.com", count=1, sample=1, **dims) -> dict:
    return {
        "count": count,
        "sum": {"edgeResponseBytes": 100 * count, "edgeRequestBytes": 10 * count},
        "avg": {"sampleInterval": sample},
        "dimensions": {
            "datetimeMinute": "2026-11-28T01:00:00Z",
            "clientIP": "203.0.113.9",
            "clientCountryName": "de",
            "clientRequestHTTPHost": host,
            "clientRequestPath": "/",
            "clientRequestHTTPMethodName": "GET",
            "edgeResponseStatus": 200,
            "userAgent": "curl/8",
            **dims,
        },
    }


def test_normalize_host():
    assert normalize_host("Camaro.Example.com:443") == "camaro.example.com"
    assert normalize_host("photos.example.com.") == "photos.example.com"
    assert normalize_host("[2001:db8::1]:8443") == "[2001:db8::1]"
    assert normalize_host("") == ""
    assert normalize_host(None) == ""


def test_parse_keeps_every_request_from_the_fixture():
    groups = groups_from("graphql_requests.json")
    rows = parse_request_groups(groups, "zone1")
    assert sum(r["count"] for r in rows) == sum(g["count"] for g in groups)
    assert sum(r["bytes_out"] for r in rows) == sum(g["sum"]["edgeResponseBytes"] for g in groups)
    first = rows[0]
    assert first["zone_id"] == "zone1"
    assert first["minute"] == datetime(2026, 11, 27, 20, 48, tzinfo=UTC)
    assert first["host"] == "photohome.example.com" and first["country"] == "US"
    # Sampled groups come back already scaled: count 2 at sample interval 2.
    assert any(r["count"] == 2 and r["sample_interval"] == 2 for r in rows)


def test_groups_differing_only_by_host_port_or_case_share_a_bucket():
    rows = parse_request_groups(
        [group("A.example.com:443", count=2), group("a.example.com", count=3, sample=4)], "z"
    )
    assert len(rows) == 1
    row = rows[0]
    assert (row["count"], row["bytes_out"], row["bytes_in"]) == (5, 500, 50)
    assert row["sample_interval"] == 4 and row["country"] == "DE"
    assert row["key"] == bucket_key("203.0.113.9", "a.example.com", "/", "GET", 200, "curl/8")


def test_rows_without_an_ip_are_dropped_and_long_paths_cut():
    rows = parse_request_groups(
        [group(clientIP=""), group(clientRequestPath="/" + "a" * 5000)], "z"
    )
    assert len(rows) == 1 and len(rows[0]["path"]) == MAX_PATH


def test_security_events_are_one_row_per_ray():
    events = fixture("graphql_firewall_events.json")["data"]["viewer"]["zones"][0][
        "firewallEventsAdaptive"
    ]
    rows = parse_security_events(events, "z")
    assert [r["ray_id"] for r in rows] == ["8f00000000000001", "8f00000000000002"]
    assert rows[0]["host"] == "photos.example.com" and rows[0]["action"] == "block"
    assert rows[1]["rule_id"] is None


def test_first_run_backfills_retention_in_chunks():
    windows = plan_windows(None, NOW, retention_days=30)
    assert windows[0].since == MINUTE - timedelta(days=30)
    assert all(w.until - w.since == CHUNK for w in windows)
    assert len(windows) == 24  # a few days per run; the next run carries on


def test_later_runs_overlap_the_cursor_and_stop_at_the_last_whole_minute():
    cursor = MINUTE - timedelta(minutes=5)
    assert plan_windows(cursor, NOW, 30) == [Window(cursor - OVERLAP, MINUTE)]
    # Up to date: the overlap is still asked again, for late analytics.
    assert plan_windows(MINUTE, NOW, 30) == [Window(MINUTE - OVERLAP, MINUTE)]
    # A cursor older than retention starts at retention.
    old = plan_windows(MINUTE - timedelta(days=60), NOW, 1)
    assert old[0].since == MINUTE - timedelta(days=1)


def test_retention_past_what_cloudflare_keeps_is_clamped():
    since = plan_windows(None, NOW, 31)[0].since
    assert MINUTE - since < timedelta(days=31)


def test_window_halves_on_minutes():
    w = Window(MINUTE, MINUTE + timedelta(minutes=5))
    first, second = w.halves()
    assert (first.until - first.since, second.until - second.since) == (
        timedelta(minutes=2),
        timedelta(minutes=3),
    )
    assert Window(MINUTE, MINUTE + timedelta(minutes=1)).halves() is None


@respx.mock
def test_a_full_page_splits_the_window_until_every_row_fits():
    """Cloudflare stand-in: one group per minute in the window, at most `limit` of them."""
    asked: list[tuple[str, str]] = []

    def respond(request: httpx.Request) -> httpx.Response:
        v = json.loads(request.content)["variables"]
        asked.append((v["since"], v["until"]))
        since = datetime.fromisoformat(v["since"].replace("Z", "+00:00"))
        until = datetime.fromisoformat(v["until"].replace("Z", "+00:00"))
        minutes = int((until - since).total_seconds() // 60)
        rows = [
            group(datetimeMinute=(since + timedelta(minutes=i)).isoformat()) for i in range(minutes)
        ]
        data = {"viewer": {"zones": [{"httpRequestsAdaptiveGroups": rows[: v["limit"]]}]}}
        return httpx.Response(200, json={"data": data})

    respx.post(f"{API}/graphql").mock(side_effect=respond)

    async def go():
        async with Cloudflare("t", sleep=no_sleep) as cf:
            return await fetch_requests(cf, "z", Window(MINUTE, MINUTE + timedelta(minutes=10)), 3)

    rows = asyncio.run(go())
    minutes = sorted(r["dimensions"]["datetimeMinute"] for r in rows)
    assert len(minutes) == 10 and len(set(minutes)) == 10
    assert len(asked) > 1
