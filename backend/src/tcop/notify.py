"""Notifications through Apprise (TCOP_APPRISE_URLS): email with mailto://, ntfy, Discord and
the other services Apprise knows (github.com/caronc/apprise/wiki).

What goes out, checked every 30 seconds by the watcher:
- **Findings** that opened, reopened or turned malicious, at TCOP_NOTIFY_MIN_VERDICT or worse:
  all waiting at once go in one message. Each opening alerts once (``alerted_at``), so the
  next detection pass seeing the same IP sends nothing.
- **Exposure changes** at TCOP_NOTIFY_EXPOSURE severity or worse (a hostname added, a tunnel
  down, a port open on the WAN), batched the same way.
- **Health problems** lasting half an hour (Cloudflare ingest, tunnels, feeds, the backup,
  ...), and again when they're fixed.
- **The daily digest** with TCOP_NOTIFY_DIGEST, at TCOP_DIGEST_HOUR local time.

At most TCOP_NOTIFY_MAX_PER_HOUR messages go out in any hour (failed tries count, so a broken
mail server isn't hammered); what's left waits and goes out together. Anything that waited
more than two days is dropped rather than sent stale.
"""

import asyncio
import logging
from collections import Counter
from datetime import UTC, datetime, timedelta

import apprise
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from tcop import state
from tcop.config import Settings
from tcop.db import get_sessionmaker
from tcop.db.models import ExposureEvent, Finding, HealthCheck, IpIntel, Notification, Request
from tcop.health import PROBLEMS

log = logging.getLogger(__name__)

PREFIX = "Traffic Cop"
MAX_LINES = 10  # items listed in one message; the rest are counted
GIVE_UP = timedelta(days=2)
RANK = {"suspicious": 1, "malicious": 2}
SEVERITY = {"info": 1, "warning": 2, "critical": 3, "off": 99}
# A problem must last this long before it's notified: a Cloudflare hiccup or a restart
# shouldn't page anyone.
HEALTH_GRACE = timedelta(minutes=30)
HEALTH_LABELS = {
    "cloudflare": "Cloudflare traffic",
    "tunnels": "The tunnels",
    "docker": "Docker",
    "wan": "The WAN check",
    "lan_scan": "The LAN scan",
    "cloudflared": "cloudflared",
    "access": "The Cloudflare Access check",
    "sensor": "The LAN sensor",
    "feeds": "The threat feeds",
    "geoip": "GeoIP",
    "abuseipdb": "AbuseIPDB",
    "detection": "Detection",
    "blocklist": "The blocklist",
    "block_sync": "The Cloudflare list sync",
    "retention": "Retention",
    "backup": "The database backup",
}
# Checks whose warnings are standing findings already sent as exposure events (an admin UI
# open to the internet), not a job failing: their health rows alert only on errors.
EVENT_REPORTED = frozenset({"access"})
NOTIFY_TYPES = {
    "info": apprise.NotifyType.INFO,
    "success": apprise.NotifyType.SUCCESS,
    "warning": apprise.NotifyType.WARNING,
    "failure": apprise.NotifyType.FAILURE,
}
DIGEST_STATE = "notify_digest"

Message = tuple[str, str, str]  # title, body, level


class NotifyError(Exception):
    pass


class Notifier:
    """Apprise, loaded with TCOP_APPRISE_URLS."""

    def __init__(self, settings: Settings) -> None:
        self.apprise = apprise.Apprise()
        urls = settings.apprise_urls.get_secret_value() if settings.apprise_urls else ""
        if urls.strip():
            self.apprise.add(urls)
        self.public_url = settings.public_url.rstrip("/") if settings.public_url else None

    @property
    def services(self) -> int:
        return len(self.apprise)

    def link(self, fragment: str) -> str | None:
        return f"{self.public_url}/{fragment}" if self.public_url else None

    def send(self, title: str, body: str, level: str = "info") -> None:
        if not self.services:
            raise NotifyError("none of TCOP_APPRISE_URLS is a URL Apprise understands")
        if not self.apprise.notify(title=title, body=body, notify_type=NOTIFY_TYPES[level]):
            raise NotifyError(f"Apprise couldn't deliver to all {self.services} services")


def deliver(
    session: Session, notifier: Notifier, kind: str, title: str, body: str, level: str
) -> bool:
    """Send and log it. Returns whether it went out."""
    error = None
    try:
        notifier.send(title, body, level)
    except Exception as exc:  # Apprise's own errors too
        error = str(exc)[:2000] or type(exc).__name__
        log.warning("notification %r failed: %s", title, error)
    session.add(
        Notification(
            kind=kind,
            title=title,
            body=body,
            ok=error is None,
            error=error,
            created_at=datetime.now(UTC),
        )
    )
    session.commit()
    return error is None


def sent_last_hour(session: Session, now: datetime) -> int:
    return (
        session.scalar(
            select(func.count())
            .select_from(Notification)
            .where(Notification.created_at >= now - timedelta(hours=1), Notification.kind != "test")
        )
        or 0
    )


def _with_link(lines: list[str], link: str | None) -> str:
    return "\n".join(lines + (["", link] if link else []))


# --- findings ------------------------------------------------------------------------------


def _where(intel: IpIntel | None) -> str:
    """ "DE, AS24940 Hetzner Online GmbH" from what GeoIP knows."""
    if intel is None:
        return ""
    parts = [intel.country or ""]
    if intel.asn:
        parts.append(f"AS{intel.asn} {intel.asn_org or ''}".strip())
    return ", ".join(p for p in parts if p)


# How each kind of finding reads in an alert title: "malicious <what> <subject>".
WHAT = {
    "ip": "IP",
    "host": "traffic spike on",
    "lan": "LAN device",
    "lan_port": "LAN traffic spike on",
    "outbound": "outbound connection to",
}


def _why(f: Finding, n: int = 3) -> list[str]:
    rules = (f.evidence or {}).get("rules") or []
    return [f"{r['summary']} (+{r['points']})" for r in rules[:n]]


def compose_findings(rows: list[tuple[Finding, IpIntel | None]], notifier: Notifier) -> Message:
    """One alert for these findings (with what's known about each IP)."""
    worst = max(rows, key=lambda r: (RANK[r[0].verdict], r[0].score))[0]
    level = "failure" if worst.verdict == "malicious" else "warning"
    if len(rows) == 1:
        f, intel = rows[0]
        what = WHAT.get(f.kind, f.kind)
        title = f"{PREFIX}: {f.verdict} {what} {f.subject}"
        if f.reopened:
            title += " (back again)"
        lines = [f"{f.subject}: {f.verdict}, score {f.score}"]
        if where := _where(intel):
            lines.append(f"From: {where}")
        evidence = f.evidence or {}
        if f.kind == "ip" and evidence.get("hosts"):
            lines.append(f"Hostnames: {', '.join(map(str, evidence['hosts']))}")
        if evidence.get("requests"):
            lines.append(f"Requests: {evidence['requests']:,} in the window")
        if evidence.get("name"):
            lines.append(f"Name: {evidence['name']}")
        if evidence.get("connections"):
            lines.append(f"Connections: {evidence['connections']:,} in the window")
        lines += ["", "Why:"] + [f"• {w}" for w in _why(f)]
        if f.kind == "ip" and f.verdict == "malicious":
            lines += ["", "It's on the blocklist now."]
        link = notifier.link(f"#/threats/{f.id}")
    else:
        counts = Counter(f.verdict for f, _ in rows)
        title = f"{PREFIX}: " + ", ".join(
            f"{counts[v]} {v}" for v in ("malicious", "suspicious") if counts[v]
        )
        title += " findings"
        lines = []
        for f, intel in rows[:MAX_LINES]:
            where = _where(intel)
            why = _why(f, 1)
            lines.append(
                f"• [{f.verdict}] {f.subject}"
                + (f" ({where})" if where else "")
                + (f": {why[0]}" if why else "")
            )
        if len(rows) > MAX_LINES:
            lines.append(f"…and {len(rows) - MAX_LINES} more")
        link = notifier.link("#/threats")
    return title, _with_link(lines, link), level


def _due_findings(session: Session, settings: Settings) -> list[Finding]:
    verdicts = [v for v, r in RANK.items() if r >= RANK[settings.notify_min_verdict]]
    return list(
        session.scalars(
            select(Finding)
            .where(
                Finding.status == "open",
                Finding.verdict.in_(verdicts),
                Finding.alerted_at.is_(None) | (Finding.alerted_at < Finding.opened_at),
            )
            .order_by(Finding.score.desc(), Finding.opened_at)
        )
    )


# --- exposure ------------------------------------------------------------------------------


def compose_exposure(events: list[ExposureEvent], notifier: Notifier) -> Message:
    worst = max(SEVERITY[e.severity] for e in events)
    level = "failure" if worst >= 3 else "warning" if worst == 2 else "info"
    if len(events) == 1:
        title = f"{PREFIX}: {events[0].message}"
        lines = [events[0].message]
    else:
        title = f"{PREFIX}: {len(events)} exposure changes"
        lines = [f"• [{e.severity}] {e.message}" for e in events[:MAX_LINES]]
        if len(events) > MAX_LINES:
            lines.append(f"…and {len(events) - MAX_LINES} more")
    return title, _with_link(lines, notifier.link("#/exposure")), level


# --- health --------------------------------------------------------------------------------

Health = tuple[HealthCheck, str]  # a row and what to say about it


def health_problems(
    session: Session, settings: Settings, now: datetime
) -> tuple[list[Health], list[Health]]:
    """Rows whose problem should be notified now, and rows whose notified problem is over."""
    problems, recovered = [], []
    overdue = timedelta(hours=settings.backup_interval_hours * 2 + 1)
    for row in session.scalars(select(HealthCheck).order_by(HealthCheck.name)):
        # A backup service that stopped writing is a problem too.
        silent = row.name == "backup" and row.checked_at < now - overdue
        since = row.problem_since or row.checked_at
        problem = row.status == "error" if row.name in EVENT_REPORTED else row.status in PROBLEMS
        failing = problem and since <= now - HEALTH_GRACE
        if (silent or failing) and row.alerted_at is None:
            message = row.message
            if silent and not failing:
                message = (
                    f"no backup since {row.checked_at.astimezone():%Y-%m-%d %H:%M}; "
                    "is the backup container running?"
                )
            problems.append((row, message))
        elif not silent and not problem and row.alerted_at is not None:
            recovered.append((row, row.message))
    return problems, recovered


def compose_health(problems: list[Health], recovered: list[Health], notifier: Notifier) -> Message:
    def label(row: HealthCheck) -> str:
        return HEALTH_LABELS.get(row.name, row.name)

    if problems:
        title = f"{PREFIX}: {', '.join(label(r) for r, _ in problems)} needs attention"
        lines = [f"• {label(r)}: {m}" for r, m in problems]
        lines += [f"• {label(r)} is working again." for r, _ in recovered]
        level = "warning"
    else:
        title = f"{PREFIX}: {', '.join(label(r) for r, _ in recovered)} working again"
        lines = [f"• {label(r)}: {m}" for r, m in recovered]
        level = "success"
    return title, _with_link(lines, notifier.link("#/status")), level


# --- the daily digest ----------------------------------------------------------------------


def compose_digest(session: Session, notifier: Notifier, now: datetime) -> Message:
    """The last 24 hours: traffic, where it came from, findings and exposure changes."""
    since = now - timedelta(days=1)
    in_day = Request.minute >= since
    n = func.sum(Request.count)
    requests, ips = session.execute(
        select(func.coalesce(n, 0), func.count(func.distinct(Request.ip))).where(in_day)
    ).one()
    countries = session.execute(
        select(Request.country, n)
        .where(in_day)
        .group_by(Request.country)
        .order_by(n.desc())
        .limit(5)
    ).all()
    top_ips = session.execute(
        select(Request.ip, func.max(Request.country), n)
        .where(in_day)
        .group_by(Request.ip)
        .order_by(n.desc())
        .limit(5)
    ).all()
    new = list(
        session.scalars(
            select(Finding)
            .where(Finding.opened_at >= since)
            .order_by(Finding.score.desc())
            .limit(MAX_LINES + 1)
        )
    )
    still_open = Counter(
        dict(
            session.execute(
                select(Finding.verdict, func.count())
                .where(Finding.status == "open")
                .group_by(Finding.verdict)
            ).all()
        )
    )
    events = list(
        session.scalars(
            select(ExposureEvent)
            .where(ExposureEvent.at >= since)
            .order_by(ExposureEvent.at)
            .limit(MAX_LINES + 1)
        )
    )

    lines = [
        f"{int(requests):,} requests from {ips:,} IP{'' if ips == 1 else 's'} in the last 24 hours."
    ]
    if countries:
        lines.append("Countries: " + ", ".join(f"{c or '??'} {int(k):,}" for c, k in countries))
    if top_ips:
        lines += ["", "Busiest IPs:"]
        lines += [f"• {ip} ({c or '??'}): {int(k):,}" for ip, c, k in top_ips]
    lines += ["", "New findings:" if new else "No new findings."]
    lines += [f"• [{f.verdict}] {f.subject}: {(_why(f, 1) or [''])[0]}" for f in new[:MAX_LINES]]
    if len(new) > MAX_LINES:
        lines.append("…and more")
    if still_open:
        lines.append(
            f"Open now: {still_open['malicious']:,} malicious, "
            f"{still_open['suspicious']:,} suspicious."
        )
    lines += ["", "Exposure changes:" if events else "No exposure changes."]
    lines += [f"• {e.message}" for e in events[:MAX_LINES]]
    if len(events) > MAX_LINES:
        lines.append("…and more")

    level = "warning" if still_open["malicious"] or new else "info"
    title = f"{PREFIX}: daily digest, {now.astimezone():%a %b} {now.astimezone().day}"
    return title, _with_link(lines, notifier.link("")), level


def digest_due(session: Session, settings: Settings, now: datetime) -> str | None:
    """Today's local date if the digest should go out now, else None."""
    if not settings.notify_digest:
        return None
    local = now.astimezone()
    today = local.date().isoformat()
    last = (state.get(session, DIGEST_STATE) or {}).get("date")
    return today if local.hour >= settings.digest_hour and last != today else None


# --- one round -----------------------------------------------------------------------------


def send_pending(session: Session, settings: Settings, notifier: Notifier, now: datetime) -> int:
    """One round, in order of urgency while the hourly cap allows: findings, exposure
    changes, health, the digest. Returns how many messages went out."""
    budget = settings.notify_max_per_hour - sent_last_hour(session, now)
    sent = 0

    def send(kind: str, message: Message) -> bool:
        nonlocal budget, sent
        budget -= 1
        ok = deliver(session, notifier, kind, *message)
        sent += ok
        return ok

    # Findings: open ones whose latest opening (or escalation) hasn't been alerted.
    due = _due_findings(session, settings)
    for f in due:
        if f.updated_at < now - GIVE_UP:
            f.alerted_at = now  # too old to be news
    fresh = [f for f in due if f.updated_at >= now - GIVE_UP]
    session.commit()
    if fresh and budget > 0:
        ips = [f.subject for f in fresh if f.kind == "ip"]
        intel = {
            str(r.ip): r
            for r in (session.scalars(select(IpIntel).where(IpIntel.ip.in_(ips))) if ips else [])
        }
        if send("finding", compose_findings([(f, intel.get(f.subject)) for f in fresh], notifier)):
            for f in fresh:
                f.alerted_at = now
            session.commit()

    # Exposure changes.
    events = list(
        session.scalars(
            select(ExposureEvent)
            .where(ExposureEvent.alerted_at.is_(None))
            .order_by(ExposureEvent.at, ExposureEvent.id)
        )
    )
    floor = SEVERITY[settings.notify_exposure]
    wanted = [e for e in events if SEVERITY.get(e.severity, 1) >= floor and e.at >= now - GIVE_UP]
    for e in events:
        if e not in wanted:
            e.alerted_at = now
    session.commit()
    if wanted and budget > 0 and send("exposure", compose_exposure(wanted, notifier)):
        for e in wanted:
            e.alerted_at = now
        session.commit()

    # Health.
    problems, recovered = health_problems(session, settings, now)
    if (problems or recovered) and budget > 0:
        if send("health", compose_health(problems, recovered, notifier)):
            for row, _ in problems:
                row.alerted_at = now
            for row, _ in recovered:
                row.alerted_at = None
        session.commit()

    # The daily digest. A failed send is retried next round (within the cap).
    today = digest_due(session, settings, now)
    if today and budget > 0 and send("digest", compose_digest(session, notifier, now)):
        state.put(session, DIGEST_STATE, {"date": today, "at": now.isoformat()})
        session.commit()
    return sent


NOTIFY_SECONDS = 30.0


async def run(settings: Settings) -> None:
    """The watcher's job. Off without TCOP_APPRISE_URLS."""
    notifier = Notifier(settings)
    if not notifier.services:
        return
    await asyncio.to_thread(_run, settings, notifier)


def _run(settings: Settings, notifier: Notifier) -> None:
    with get_sessionmaker()() as session:
        send_pending(session, settings, notifier, datetime.now(UTC))
