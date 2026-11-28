"""AbuseIPDB lookups (optional, TCOP_ABUSEIPDB_API_KEY), within the free plan's daily budget.

Only IPs that already look bad are looked up, the worst first, never every visitor. The
budget (TCOP_ABUSEIPDB_DAILY_LIMIT, 1,000 by default) counts per UTC day, as AbuseIPDB
does, and is kept in ``app_state`` so a restart doesn't spend it twice. A 429, or the API
saying none are left, pauses lookups until AbuseIPDB's reset time.
"""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import httpx
from sqlalchemy import text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from tcop import state
from tcop.db.models import IpIntel

CHECK_URL = "https://api.abuseipdb.com/api/v2/check"
MAX_AGE_DAYS = 90
CACHE = timedelta(days=7)
STATE = "abuseipdb"


class AbuseIpdbError(Exception):
    pass


class AuthError(AbuseIpdbError):
    pass


class RateLimited(AbuseIpdbError):
    def __init__(self, until: datetime) -> None:
        super().__init__(f"rate limited until {until.isoformat(timespec='minutes')}")
        self.until = until


@dataclass
class Budget:
    day: str  # UTC date the count is for
    used: int
    paused_until: datetime | None = None

    def left(self, limit: int, now: datetime) -> int:
        if self.paused_until is not None and now < self.paused_until:
            return 0
        return max(0, limit - self.used)


def _next_midnight(now: datetime) -> datetime:
    return (now.astimezone(UTC) + timedelta(days=1)).replace(
        hour=0, minute=0, second=0, microsecond=0
    )


def load_budget(session: Session, now: datetime) -> Budget:
    """Today's budget; a new UTC day starts from zero."""
    raw = state.get(session, STATE) or {}
    day = now.astimezone(UTC).date().isoformat()
    paused = raw.get("paused_until")
    paused_until = datetime.fromisoformat(paused) if paused else None
    if paused_until is not None and paused_until <= now:
        paused_until = None
    used = int(raw.get("used") or 0) if raw.get("day") == day else 0
    return Budget(day, used, paused_until)


def save_budget(session: Session, budget: Budget) -> None:
    state.put(
        session,
        STATE,
        {
            "day": budget.day,
            "used": budget.used,
            "paused_until": budget.paused_until.isoformat() if budget.paused_until else None,
        },
    )


def _time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def parse_check(data: dict) -> dict:
    """``ip_intel`` columns from a /check response's ``data``."""
    return {
        "abuse_score": int(data.get("abuseConfidenceScore") or 0),
        "abuse_reports": int(data.get("totalReports") or 0),
        "abuse_users": int(data.get("numDistinctUsers") or 0),
        "abuse_last_reported": _time(data.get("lastReportedAt")),
        "abuse_usage": data.get("usageType"),
        "abuse_isp": data.get("isp"),
        "abuse_domain": data.get("domain"),
        "abuse_is_tor": bool(data.get("isTor")),
    }


def _reset(resp: httpx.Response, now: datetime) -> datetime:
    """When lookups may resume: Retry-After, else X-RateLimit-Reset, else UTC midnight."""
    retry = resp.headers.get("Retry-After")
    if retry and retry.isdigit():
        return now + timedelta(seconds=int(retry))
    reset = resp.headers.get("X-RateLimit-Reset")
    if reset and reset.isdigit():
        return datetime.fromtimestamp(int(reset), UTC)
    return _next_midnight(now)


async def check(
    client: httpx.AsyncClient, key: str, ip: str, now: datetime
) -> tuple[dict, datetime | None]:
    """One lookup: the ``ip_intel`` columns, and when to pause if that used the last of
    AbuseIPDB's own quota. Raises AuthError, RateLimited or AbuseIpdbError."""
    try:
        resp = await client.get(
            CHECK_URL,
            params={"ipAddress": ip, "maxAgeInDays": MAX_AGE_DAYS},
            headers={"Key": key, "Accept": "application/json"},
        )
    except httpx.HTTPError as exc:
        raise AbuseIpdbError(f"{exc.__class__.__name__} {exc}".strip()) from exc
    if resp.status_code in (401, 403):
        raise AuthError(f"AbuseIPDB rejected the API key (HTTP {resp.status_code})")
    if resp.status_code == 429:
        raise RateLimited(_reset(resp, now))
    if resp.status_code >= 400:
        raise AbuseIpdbError(f"HTTP {resp.status_code} for {ip}")
    try:
        data = resp.json()["data"]
    except (ValueError, KeyError, TypeError) as exc:
        raise AbuseIpdbError(f"unexpected response for {ip}") from exc
    remaining = resp.headers.get("X-RateLimit-Remaining")
    pause = _reset(resp, now) if remaining is not None and remaining == "0" else None
    return parse_check(data), pause


def store(session: Session, ip: str, values: dict, now: datetime) -> None:
    row = {"ip": ip, **values, "abuse_checked_at": now}
    stmt = insert(IpIntel).values(**row)
    session.execute(
        stmt.on_conflict_do_update(
            index_elements=["ip"], set_={k: stmt.excluded[k] for k in row if k != "ip"}
        )
    )


# IPs seen in the last day that look bad, worst first: the highest finding score, then on
# more malicious feeds, then acted on by Cloudflare's security features, then busiest. Skips
# those looked up within CACHE.
_CANDIDATES = text("""
    WITH seen AS (
        SELECT ip, sum(n) AS n FROM (
            SELECT ip, count AS n FROM requests WHERE minute >= :since
            UNION ALL
            SELECT ip, 1 FROM security_events WHERE at >= :since
        ) u GROUP BY ip
    ), ranked AS (
        SELECT s.ip, s.n,
            (SELECT count(DISTINCT f.feed) FROM feed_entries f
             JOIN feeds fd ON fd.name = f.feed AND fd.kind = 'malicious'
             WHERE f.network >>= s.ip) AS feeds,
            EXISTS (SELECT 1 FROM security_events e
                    WHERE e.ip = s.ip AND e.at >= :since) AS cf,
            (SELECT f.score FROM findings f
             WHERE f.kind = 'ip' AND f.subject = host(s.ip)) AS score
        FROM seen s
    )
    SELECT r.ip FROM ranked r LEFT JOIN ip_intel i ON i.ip = r.ip
    WHERE (r.feeds > 0 OR r.cf OR r.score IS NOT NULL)
      AND (i.abuse_checked_at IS NULL OR i.abuse_checked_at < :stale)
    ORDER BY r.score DESC NULLS LAST, r.feeds DESC, r.cf DESC, r.n DESC, r.ip
    LIMIT :limit
""")


def candidates(session: Session, now: datetime, limit: int) -> list[str]:
    if limit <= 0:
        return []
    rows = session.scalars(
        _CANDIDATES, {"since": now - timedelta(days=1), "stale": now - CACHE, "limit": limit}
    )
    return [str(ip) for ip in rows]
