"""Pulling traffic out of Cloudflare's GraphQL Analytics API, and shaping it into rows.

Two datasets (docs/cloudflare.md):

- ``httpRequestsAdaptiveGroups``: requests grouped by minute and by client and request. On
  busy minutes Cloudflare samples, and ``count`` and the byte sums come back already scaled up
  by the sample interval, so they're estimates.
- ``firewallEventsAdaptive``: one row per request a Cloudflare security feature acted on.

A query returns at most PAGE rows. When a window comes back full, it's split in half and each
half is asked again, down to one minute.
"""

import hashlib
import logging
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from tcop.cloudflare import Cloudflare

log = logging.getLogger(__name__)

PAGE = 10_000
# Long paths and user agents are cut to this many characters before storing.
MAX_PATH = 2048
MAX_UA = 1024

REQUESTS_QUERY = """
query Requests($zone: String!, $since: Time!, $until: Time!, $limit: Int!) {
  viewer { zones(filter: {zoneTag: $zone}) {
    httpRequestsAdaptiveGroups(
      limit: $limit
      filter: {datetime_geq: $since, datetime_lt: $until}
      orderBy: [datetimeMinute_ASC]
    ) {
      count
      sum { edgeResponseBytes edgeRequestBytes }
      avg { sampleInterval }
      dimensions {
        datetimeMinute clientIP clientCountryName clientRequestHTTPHost clientRequestPath
        clientRequestHTTPMethodName edgeResponseStatus userAgent
      }
    }
  } }
}"""

SECURITY_QUERY = """
query SecurityEvents($zone: String!, $since: Time!, $until: Time!, $limit: Int!) {
  viewer { zones(filter: {zoneTag: $zone}) {
    firewallEventsAdaptive(
      limit: $limit
      filter: {datetime_geq: $since, datetime_lt: $until}
      orderBy: [datetime_ASC]
    ) {
      datetime rayName clientIP clientCountryName clientRequestHTTPHost clientRequestPath
      clientRequestHTTPMethodName action source ruleId userAgent
    }
  } }
}"""


@dataclass(frozen=True)
class Window:
    """[since, until), both on whole minutes, in UTC."""

    since: datetime
    until: datetime

    def halves(self) -> tuple["Window", "Window"] | None:
        """Split on a minute boundary; None when it's one minute already."""
        minutes = int((self.until - self.since).total_seconds() // 60)
        if minutes < 2:
            return None
        mid = self.since + timedelta(minutes=minutes // 2)
        return Window(self.since, mid), Window(mid, self.until)


def _iso(d: datetime) -> str:
    return d.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _time(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


_PORT = re.compile(r":\d+$")


def normalize_host(host: str | None) -> str:
    """Lowercase, no trailing dot, no port: "Camaro.Example.com:443" -> "camaro.example.com".
    IPv6 literals keep their brackets and lose only the port."""
    h = (host or "").strip().lower()
    if h.startswith("["):
        h = h[: h.index("]") + 1] if "]" in h else h
    elif h.count(":") == 1:
        h = _PORT.sub("", h)
    return h.rstrip(".")


def bucket_key(ip: str, host: str, path: str, method: str, status: int, ua: str) -> uuid.UUID:
    raw = "\0".join((ip, host, path, method, str(status), ua)).encode()
    return uuid.UUID(bytes=hashlib.md5(raw, usedforsecurity=False).digest())


def _country(value: str | None) -> str | None:
    return (value or "").strip().upper()[:8] or None


def parse_request_groups(groups: list[dict], zone_id: str) -> list[dict]:
    """Rows for the ``requests`` table. Groups that only differ by the host's port or case
    fall into one bucket, with their counts added up."""
    rows: dict[tuple[datetime, uuid.UUID], dict] = {}
    for g in groups:
        d = g.get("dimensions") or {}
        ip = d.get("clientIP") or ""
        if not ip:
            continue
        host = normalize_host(d.get("clientRequestHTTPHost"))
        path = (d.get("clientRequestPath") or "")[:MAX_PATH]
        method = (d.get("clientRequestHTTPMethodName") or "")[:16]
        status = int(d.get("edgeResponseStatus") or 0)
        ua = (d.get("userAgent") or "")[:MAX_UA]
        minute = _time(d["datetimeMinute"])
        key = bucket_key(ip, host, path, method, status, ua)
        sums = g.get("sum") or {}
        sample = float((g.get("avg") or {}).get("sampleInterval") or 1)
        row = rows.get((minute, key))
        if row is None:
            rows[(minute, key)] = {
                "zone_id": zone_id,
                "minute": minute,
                "ip": ip,
                "country": _country(d.get("clientCountryName")),
                "host": host,
                "path": path,
                "method": method,
                "status": status,
                "ua": ua,
                "count": int(g.get("count") or 0),
                "bytes_out": int(sums.get("edgeResponseBytes") or 0),
                "bytes_in": int(sums.get("edgeRequestBytes") or 0),
                "sample_interval": sample,
                "key": key,
            }
        else:
            row["count"] += int(g.get("count") or 0)
            row["bytes_out"] += int(sums.get("edgeResponseBytes") or 0)
            row["bytes_in"] += int(sums.get("edgeRequestBytes") or 0)
            row["sample_interval"] = max(row["sample_interval"], sample)
    return list(rows.values())


def parse_security_events(events: list[dict], zone_id: str) -> list[dict]:
    """Rows for the ``security_events`` table, one per ray ID."""
    rows: dict[str, dict] = {}
    for e in events:
        ray, ip = e.get("rayName") or "", e.get("clientIP") or ""
        if not ray or not ip:
            continue
        rows[ray] = {
            "zone_id": zone_id,
            "at": _time(e["datetime"]),
            "ray_id": ray[:32],
            "ip": ip,
            "country": _country(e.get("clientCountryName")),
            "host": normalize_host(e.get("clientRequestHTTPHost")),
            "path": (e.get("clientRequestPath") or "")[:MAX_PATH],
            "method": (e.get("clientRequestHTTPMethodName") or "")[:16],
            "action": (e.get("action") or "")[:32],
            "source": (e.get("source") or "")[:32],
            "rule_id": (e.get("ruleId") or "")[:64] or None,
            "ua": (e.get("userAgent") or "")[:MAX_UA],
        }
    return list(rows.values())


async def _fetch(
    cf: Cloudflare, query: str, field: str, zone_id: str, window: Window, page: int
) -> list[dict]:
    data = await cf.graphql(
        query,
        {"zone": zone_id, "since": _iso(window.since), "until": _iso(window.until), "limit": page},
    )
    zones = (data.get("viewer") or {}).get("zones") or []
    rows = (zones[0].get(field) if zones else None) or []
    if len(rows) < page:
        return rows
    halves = window.halves()
    if halves is None:
        log.warning(
            "%s for zone %s: the minute at %s has %d rows or more; keeping the first %d",
            field,
            zone_id,
            _iso(window.since),
            page,
            page,
        )
        return rows
    out: list[dict] = []
    for half in halves:
        out.extend(await _fetch(cf, query, field, zone_id, half, page))
    return out


async def fetch_requests(
    cf: Cloudflare, zone_id: str, window: Window, page: int = PAGE
) -> list[dict]:
    return await _fetch(cf, REQUESTS_QUERY, "httpRequestsAdaptiveGroups", zone_id, window, page)


async def fetch_security_events(
    cf: Cloudflare, zone_id: str, window: Window, page: int = PAGE
) -> list[dict]:
    return await _fetch(cf, SECURITY_QUERY, "firewallEventsAdaptive", zone_id, window, page)
