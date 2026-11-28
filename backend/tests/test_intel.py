"""Threat feeds, AbuseIPDB and GeoIP, without a database or network."""

import asyncio
import gzip
import io
import json
import tarfile
import urllib.error
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import maxminddb
import pytest
import respx

from tcop.config import get_settings
from tcop.intel import abuseipdb, feeds, geoip

FIXTURES = Path(__file__).parent / "fixtures" / "feeds"
NOW = datetime(2026, 11, 28, 12, tzinfo=UTC)


def text(name):
    return (FIXTURES / name).read_text(encoding="utf-8")


# --- feeds ------------------------------------------------------------------------------


def test_plain_lists_are_parsed_and_bogons_dropped():
    nets, skipped = feeds.parse(text("netset.txt"))
    assert nets == [
        "11.1.1.0/24",  # host bits cleared
        "11.2.0.0/16",
        "11.3.3.3/32",  # once
        "2a0f:f000::/32",
        "11.4.4.4/32",
        "11.5.5.5/32",
    ]
    # 0/8, 10/8, 192.168/16, 127.0.0.1, a /4, and the junk line.
    assert skipped == 6


def test_spamhaus_json_lines_are_parsed():
    assert feeds.parse(text("drop_v4.json")) == (["11.6.0.0/20", "11.7.0.0/24"], 0)
    assert feeds.parse(text("drop_v6.json"))[0] == ["2a0e:9000::/32"]
    # Spamhaus's older text format: "net ; SBL id".
    assert feeds.parse("; header\n11.8.0.0/16 ; SBL1\n")[0] == ["11.8.0.0/16"]


def test_feed_settings():
    assert [f.name for f in feeds.configured("", "")] == list(feeds.BUILTIN)
    assert feeds.configured("none", "") == []
    chosen = feeds.configured(" CINS_army , tor_exits,cins_army", "mine=https://x.test/l.txt")
    assert [(f.name, f.kind) for f in chosen] == [
        ("cins_army", "malicious"),
        ("tor_exits", "tor"),
        ("mine", "malicious"),
    ]
    assert chosen[2].urls == ("https://x.test/l.txt",)
    for bad_feeds, bad_extra in [
        ("firehol", ""),
        ("", "mine"),
        ("", "Bad Name=https://x"),
        ("", "mine=ftp://x"),
        ("", "cins_army=https://x"),
    ]:
        with pytest.raises(ValueError):
            feeds.configured(bad_feeds, bad_extra)


def _download(feed):
    async def go():
        async with httpx.AsyncClient() as client:
            return await feeds.download(client, feed)

    return asyncio.run(go())


@respx.mock
def test_a_feed_merges_all_its_urls():
    respx.get("https://www.spamhaus.org/drop/drop_v4.json").respond(text=text("drop_v4.json"))
    respx.get("https://www.spamhaus.org/drop/drop_v6.json").respond(text=text("drop_v6.json"))
    assert _download(feeds.BUILTIN["spamhaus_drop"]) == [
        "11.6.0.0/20",
        "11.7.0.0/24",
        "2a0e:9000::/32",
    ]


@respx.mock
def test_failed_or_empty_downloads_are_errors():
    feed = feeds.FeedDef("x", "malicious", ("https://x.test/list",))
    route = respx.get("https://x.test/list")
    route.respond(503)
    with pytest.raises(feeds.FeedError, match="HTTP 503"):
        _download(feed)
    route.respond(text="<html>maintenance</html>")
    with pytest.raises(feeds.FeedError, match="no addresses"):
        _download(feed)
    route.mock(side_effect=httpx.ConnectError("refused"))
    with pytest.raises(feeds.FeedError, match="ConnectError"):
        _download(feed)


# --- AbuseIPDB --------------------------------------------------------------------------

CHECK = {
    "data": {
        "ipAddress": "11.3.3.3",
        "isPublic": True,
        "abuseConfidenceScore": 97,
        "countryCode": "US",
        "usageType": "Data Center/Web Hosting/Transit",
        "isp": "Example Hosting",
        "domain": "example.net",
        "isTor": False,
        "totalReports": 412,
        "numDistinctUsers": 88,
        "lastReportedAt": "2026-11-28T10:01:02+00:00",
    }
}


def test_abuseipdb_responses_are_parsed():
    v = abuseipdb.parse_check(CHECK["data"])
    assert (v["abuse_score"], v["abuse_reports"], v["abuse_users"]) == (97, 412, 88)
    assert v["abuse_last_reported"] == datetime(2026, 11, 28, 10, 1, 2, tzinfo=UTC)
    assert v["abuse_usage"].startswith("Data Center") and v["abuse_is_tor"] is False
    empty = abuseipdb.parse_check({})
    assert empty["abuse_score"] == 0 and empty["abuse_last_reported"] is None


def test_budget():
    b = abuseipdb.Budget("2026-11-28", 990)
    assert b.left(1000, NOW) == 10 and b.left(500, NOW) == 0
    b.paused_until = NOW + timedelta(hours=1)
    assert b.left(1000, NOW) == 0 and b.left(1000, NOW + timedelta(hours=2)) == 10


def _check(ip="11.3.3.3"):
    async def go():
        async with httpx.AsyncClient() as client:
            return await abuseipdb.check(client, "k", ip, NOW)

    return asyncio.run(go())


@respx.mock
def test_abuseipdb_check():
    route = respx.get(abuseipdb.CHECK_URL)
    route.respond(json=CHECK, headers={"X-RateLimit-Remaining": "41"})
    values, pause = _check()
    assert values["abuse_score"] == 97 and pause is None
    sent = route.calls.last.request
    assert sent.headers["Key"] == "k" and sent.url.params["ipAddress"] == "11.3.3.3"

    # The last of AbuseIPDB's quota: pause until its reset time.
    reset = int((NOW + timedelta(hours=3)).timestamp())
    route.respond(
        json=CHECK, headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": str(reset)}
    )
    assert _check()[1] == NOW + timedelta(hours=3)

    route.respond(429, headers={"Retry-After": "600"})
    with pytest.raises(abuseipdb.RateLimited) as exc:
        _check()
    assert exc.value.until == NOW + timedelta(minutes=10)
    route.respond(429)
    with pytest.raises(abuseipdb.RateLimited) as exc:
        _check()
    assert exc.value.until == datetime(2026, 11, 29, tzinfo=UTC)

    route.respond(401, json={"errors": [{"detail": "Authentication failed"}]})
    with pytest.raises(abuseipdb.AuthError):
        _check()
    route.respond(500)
    with pytest.raises(abuseipdb.AbuseIpdbError, match="HTTP 500"):
        _check()


# --- GeoIP (ported from network_mapper's tests) -----------------------------------------

WEEK = timedelta(days=7)
COUNTRY = {"11.3.3.3": {"country": {"iso_code": "DE"}}}
ASN = {"11.3.3.3": {"autonomous_system_number": 64500, "autonomous_system_organization": "Ex"}}


class FakeReader:
    """Stands in for maxminddb's reader: the test "databases" are JSON {ip: record}."""

    def __init__(self, path) -> None:
        try:
            self.records = json.loads(Path(path).read_text(encoding="utf-8"))
        except ValueError as exc:
            raise maxminddb.InvalidDatabaseError(str(exc)) from exc

    def get(self, ip):
        return self.records.get(ip)

    def close(self) -> None:
        pass


@pytest.fixture
def fake_mmdb(monkeypatch):
    monkeypatch.setattr(geoip.maxminddb, "open_database", FakeReader)


def gz(records) -> bytes:
    return gzip.compress(json.dumps(records).encode())


def tgz(edition, records) -> bytes:
    data = json.dumps(records).encode()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo(f"{edition}_20261101/{edition}.mmdb")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


@pytest.fixture
def server(monkeypatch, fake_mmdb):
    """Fake download server: URL -> bytes; anything else fails like a 404."""
    files: dict[str, bytes] = {}
    fetched: list[str] = []

    def fetch(url, dest, timeout):
        fetched.append(url)
        if url not in files:
            raise urllib.error.HTTPError(url, 404, "Not Found", None, None)
        dest.write_bytes(files[url])

    monkeypatch.setattr(geoip, "_fetch", fetch)
    return files, fetched


def dbip_url(kind, month):
    return geoip.DBIP_URL.format(kind=kind, month=month)


def serve_dbip(files, month):
    files[dbip_url("country-lite", month)] = gz(COUNTRY)
    files[dbip_url("asn-lite", month)] = gz(ASN)


def test_parse_records():
    assert geoip.parse_records(COUNTRY["11.3.3.3"], ASN["11.3.3.3"]) == geoip.IpGeo(
        "DE", 64500, "Ex"
    )
    assert geoip.parse_records(None, None) == geoip.IpGeo(None, None, None)


def test_is_due():
    maxmind = geoip.Meta(geoip.MAXMIND, "2026-11-01", NOW - timedelta(days=1))
    dbip = geoip.Meta(geoip.DBIP, "2026-11", NOW - timedelta(days=20))
    assert geoip.is_due(None, False, NOW, WEEK)
    assert not geoip.is_due(maxmind, True, NOW, WEEK)
    assert geoip.is_due(maxmind, True, NOW + WEEK, WEEK)
    assert geoip.is_due(maxmind, False, NOW, WEEK)  # key removed: switch to DB-IP
    assert not geoip.is_due(dbip, False, NOW, WEEK)  # this month's release, however old
    assert geoip.is_due(dbip, True, NOW, WEEK)  # key added: switch to MaxMind
    assert geoip.is_due(dbip, False, NOW + timedelta(days=5), WEEK)  # December's is out


def test_dbip_falls_back_to_last_month_then_skips_it(server, tmp_path):
    files, fetched = server
    serve_dbip(files, "2026-10")  # November's isn't out yet
    meta = geoip.download(tmp_path, geoip.DBIP, NOW)
    assert (meta.source, meta.version) == (geoip.DBIP, "2026-10")
    assert geoip.read_meta(tmp_path) == meta
    assert geoip.GeoDb(tmp_path).lookup("11.3.3.3") == geoip.IpGeo("DE", 64500, "Ex")
    assert not list(tmp_path.glob(".download-*"))

    fetched.clear()  # still no November release: October isn't fetched again
    assert geoip.download(tmp_path, geoip.DBIP, NOW, installed=meta) is None
    assert fetched == [dbip_url("country-lite", "2026-11")]


def test_maxmind_archives_are_unpacked(server, tmp_path):
    files, _ = server
    for edition, records in (("GeoLite2-Country", COUNTRY), ("GeoLite2-ASN", ASN)):
        files[geoip.MAXMIND_URL.format(edition=edition, key="k")] = tgz(edition, records)
    meta = geoip.download(tmp_path, geoip.MAXMIND, NOW, key="k")
    assert (meta.source, meta.version) == (geoip.MAXMIND, "2026-11-28")
    assert geoip.GeoDb(tmp_path).lookup("11.3.3.3").asn == 64500


def test_failed_or_corrupt_download_keeps_what_was_installed(server, tmp_path):
    files, _ = server
    serve_dbip(files, "2026-10")
    before = geoip.download(tmp_path, geoip.DBIP, NOW)
    files[dbip_url("country-lite", "2026-11")] = gzip.compress(b"not a database")
    files[dbip_url("asn-lite", "2026-11")] = gz(ASN)
    with pytest.raises(ValueError, match="corrupt"):
        geoip.download(tmp_path, geoip.DBIP, NOW, installed=before)
    with pytest.raises(OSError):
        geoip.download(tmp_path, geoip.MAXMIND, NOW, key="bad")
    assert geoip.read_meta(tmp_path) == before
    assert geoip.GeoDb(tmp_path).lookup("11.3.3.3").country == "DE"


def test_intel_settings(monkeypatch):
    monkeypatch.setenv("TCOP_INTEL_FEEDS", "# blank for all")
    monkeypatch.setenv("TCOP_ABUSEIPDB_API_KEY", "# optional")
    s = get_settings()
    assert s.intel_feeds == "" and s.abuseipdb_api_key is None
    assert s.abuseipdb_daily_limit == 1000 and s.geoip_dir == "/geoip"
