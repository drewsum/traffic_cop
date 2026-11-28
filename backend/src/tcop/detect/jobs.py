"""The watcher's detection job: score the last 24 hours after every ingest, and keep the
findings up to date. Health check ``detection``.

A subject (an IP, or a hostname for a traffic spike) scoring at least TCOP_SUSPICIOUS_SCORE
gets a finding, open until acknowledged. The finding keeps the worst score and its
evidence, and is marked for a new alert (``alerted_at`` cleared) when it turns malicious.
Once acknowledged, only traffic after the acknowledgement counts: if that scores again,
the finding reopens.

The first run also scores the traffic already stored, a day at a time, so past attacks
show up as findings; those are marked alerted, since they're history.
"""

import ipaddress
import logging
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from tcop import health, state
from tcop.blocklist import store
from tcop.config import Settings
from tcop.db import get_sessionmaker
from tcop.db.models import Finding, Hostname
from tcop.detect import lan, rules
from tcop.detect.lan import LAN_RULES, Flow, LanConfig, LanContext
from tcop.detect.rules import Config, Context, Row
from tcop.detect.score import Score, Thresholds, parse_weights, score
from tcop.intel import feeds
from tcop.lan.store import STATE as SENSOR_STATE

log = logging.getLogger(__name__)

WINDOW = timedelta(hours=24)
STATE = "detect"
OPEN = "open"
ACKED = "acknowledged"

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class Setup:
    """Everything detection takes from the settings. Raises ValueError naming a bad one."""

    def __init__(self, settings: Settings) -> None:
        self.weights = parse_weights(settings.rule_weights)
        if settings.malicious_score <= settings.suspicious_score:
            raise ValueError("TCOP_MALICIOUS_SCORE must be above TCOP_SUSPICIOUS_SCORE")
        self.thresholds = Thresholds(settings.suspicious_score, settings.malicious_score)
        home = {c.strip().upper() for c in settings.home_countries.split(",") if c.strip()}
        bad = sorted(c for c in home if len(c) != 2 or not c.isalpha())
        if bad:
            raise ValueError(f"TCOP_HOME_COUNTRIES takes two-letter codes, not {', '.join(bad)}")
        self.config = Config(
            home_countries=frozenset(home),
            probes=rules.parse_extra_probes(settings.extra_probe_paths),
            brute_force_threshold=settings.brute_force_threshold,
            enumeration_threshold=settings.enumeration_threshold,
            spike_factor=settings.spike_factor,
        )
        self.lan = LanConfig(
            port_scan_threshold=settings.lan_port_scan_threshold,
            brute_force_threshold=settings.lan_brute_force_threshold,
            spike_factor=settings.spike_factor,
        )
        self.allow: list[Network] = store.settings_allow(settings.allow_ips)


def allowlist(session: Session, setup: Setup) -> list[Network]:
    """The allowlist, TCOP_ALLOW_IPS, and the NAS's own WAN IP (visits from home)."""
    return [a.network for a in store.allowed(session, setup.allow)]


def _allowed(ip: str, nets: list[Network], cache: dict[str, bool]) -> bool:
    if ip not in cache:
        addr = ipaddress.ip_address(ip)
        cache[ip] = any(addr in n for n in nets)
    return cache[ip]


_ROWS = text("""
    SELECT host(ip), minute, host, path, method, status, ua, count, country, bytes_out
    FROM requests WHERE minute >= :since AND minute < :until
""")
_EVENTS = text("""
    SELECT host(ip), at, action FROM security_events WHERE at >= :since AND at < :until
""")
_ABUSE = text("""
    SELECT host(ip), abuse_score, abuse_reports FROM ip_intel
    WHERE ip = ANY(CAST(:ips AS inet[])) AND abuse_checked_at IS NOT NULL
""")
# For the (host, country) pairs in the window: whether each was seen before it, and when each
# host was first seen. Both use the (host, minute) index.
_SEEN_BEFORE = text("""
    SELECT w.host, w.country FROM (
        SELECT DISTINCT host, country FROM requests
        WHERE minute >= :since AND minute < :until AND country IS NOT NULL
    ) w
    WHERE EXISTS (SELECT 1 FROM requests r
                  WHERE r.host = w.host AND r.minute < :since AND r.country = w.country)
""")
_HOST_FIRST_SEEN = text("""
    SELECT w.host, (SELECT min(minute) FROM requests r WHERE r.host = w.host)
    FROM (SELECT DISTINCT host FROM requests WHERE minute >= :since AND minute < :until) w
""")
_HOURLY = text("""
    SELECT host, date_bin('1 hour', minute, TIMESTAMPTZ '2000-01-01 00:00+00') AS hour,
           sum(count), sum(bytes_out)
    FROM requests
    WHERE minute >= :since AND minute < :until
      AND NOT ip <<= ANY(CAST(:allow AS inet[]))
    GROUP BY host, hour
""")


def build_context(
    session: Session,
    setup: Setup,
    since: datetime,
    until: datetime,
    acked: dict[tuple[str, str], datetime],
) -> Context:
    """The window's traffic and intel. Allowlisted IPs are left out, and so is an
    acknowledged IP's traffic from before its acknowledgement."""
    nets = allowlist(session, setup)
    cache: dict[str, bool] = {}

    def keep(ip: str, at: datetime) -> bool:
        if _allowed(ip, nets, cache):
            return False
        since_ack = acked.get((rules.IP, ip))
        return since_ack is None or at > since_ack

    params = {"since": since, "until": until}
    rows = [
        Row(ip, minute, host, path, method, status, ua, count, country, bytes_out)
        for ip, minute, host, path, method, status, ua, count, country, bytes_out in (
            session.execute(_ROWS, params)
        )
        if keep(ip, minute)
    ]
    cf_actions: dict[str, Counter] = defaultdict(Counter)
    for ip, at, action in session.execute(_EVENTS, params):
        if keep(ip, at):
            cf_actions[ip][action] += 1
    ips = sorted({r.ip for r in rows} | set(cf_actions))
    malicious = {
        ip: [h.feed for h in found if h.kind == feeds.MALICIOUS]
        for ip, found in feeds.hits(session, ips).items()
    }
    abuse = {
        ip: (score or 0, reports or 0)
        for ip, score, reports in session.execute(_ABUSE, {"ips": ips})
    }
    ingress = sorted(
        set(session.scalars(select(Hostname.hostname).where(Hostname.in_ingress, Hostname.active)))
    )
    hourly: dict[str, dict[datetime, tuple[int, int]]] = defaultdict(dict)
    hourly_params = {
        "since": since - timedelta(days=rules.SPIKE_DAYS),
        "until": until,
        "allow": [str(n) for n in nets],
    }
    for host, hour, n, b in session.execute(_HOURLY, hourly_params):
        hourly[host][hour.astimezone(UTC)] = (int(n), int(b))
    return Context(
        since=since,
        until=until,
        rows=rows,
        config=setup.config,
        feeds={ip: f for ip, f in malicious.items() if f},
        abuse=abuse,
        cf_actions=dict(cf_actions),
        ingress=ingress or None,
        seen_before={(h, c) for h, c in session.execute(_SEEN_BEFORE, params)},
        host_first_seen={h: t for h, t in session.execute(_HOST_FIRST_SEEN, params) if t},
        hourly=dict(hourly),
        host_acked={s: t for (k, s), t in acked.items() if k == rules.HOST},
    )


def _activity(ctx: Context) -> dict[tuple[str, str], tuple[datetime, datetime, int, list[str]]]:
    """Per subject in the window: first and last seen, requests, and busiest hostnames."""
    spans: dict[tuple[str, str], list] = {}
    hosts: dict[str, Counter] = defaultdict(Counter)
    for r in ctx.rows:
        key = (rules.IP, r.ip)
        span = spans.setdefault(key, [r.minute, r.minute, 0])
        span[0], span[1] = min(span[0], r.minute), max(span[1], r.minute)
        span[2] += r.count
        hosts[r.ip][r.host] += r.count
    for host, hours in ctx.hourly.items():
        inside = [h for h in hours if ctx.since <= h < ctx.until]
        if inside:
            total = sum(hours[h][0] for h in inside)
            spans[(rules.HOST, host)] = [min(inside), max(inside) + timedelta(hours=1), total]
    out = {}
    for key, (first, last, n) in spans.items():
        top = [h for h, _ in hosts[key[1]].most_common(5)] if key[0] == rules.IP else [key[1]]
        out[key] = (first, last, n, top)
    return out


def _evidence(s: Score, setup: Setup, ctx: Context, activity: tuple | None) -> dict:
    n, top = activity[2:] if activity else (0, [])
    countries = sorted({r.country for r in ctx.rows if r.ip == s.subject and r.country})
    return {
        "rules": s.evidence(setup.weights),
        "window": {"since": ctx.since.isoformat(), "until": ctx.until.isoformat()},
        "requests": n,
        "hosts": top,
        "countries": countries,
    }


def apply(
    session: Session,
    setup: Setup,
    ctx: Context,
    scores: dict[tuple[str, str], Score],
    at: datetime,
    history: bool = False,
) -> Counter:
    """Open, update and reopen findings from one window's scores. ``history``: the window
    is from the first run's backfill, so new findings count as already alerted."""
    activity = _activity(ctx)
    return apply_scores(
        session,
        setup,
        scores,
        {k: (v[0], v[1]) for k, v in activity.items()},
        lambda s: _evidence(s, setup, ctx, activity.get((s.kind, s.subject))),
        at,
        history,
    )


Span = tuple[datetime, datetime]


def apply_scores(
    session: Session,
    setup: Setup,
    scores: dict[tuple[str, str], Score],
    activity: dict[tuple[str, str], Span],
    evidence_of,
    at: datetime,
    history: bool = False,
) -> Counter:
    """The findings side of ``apply``, for any kind of subject: ``activity`` is when each
    subject was first and last seen in the window, ``evidence_of(score)`` its evidence."""
    subjects = {k for k in activity} | set(scores)
    existing = {
        (f.kind, f.subject): f
        for f in session.scalars(
            select(Finding).where(Finding.subject.in_(sorted({s for _, s in subjects})))
        )
    }
    counts: Counter = Counter()
    for key, finding in existing.items():
        if key in activity:  # seen again, whatever it scored
            finding.last_seen = max(finding.last_seen, activity[key][1])
    for key, s in scores.items():
        verdict = setup.thresholds.verdict(s.score)
        if verdict is None:
            continue
        first, last = (activity[key][0], activity[key][1]) if key in activity else (at, at)
        evidence = evidence_of(s)
        finding = existing.get(key)
        if finding is None:
            session.add(
                Finding(
                    kind=s.kind,
                    subject=s.subject,
                    status=OPEN,
                    verdict=verdict,
                    score=s.score,
                    evidence=evidence,
                    opened_at=at,
                    alerted_at=at if history else None,
                    first_seen=first,
                    last_seen=last,
                    updated_at=at,
                    reopened=0,
                )
            )
            counts["opened"] += 1
        elif finding.status == ACKED:
            finding.status = OPEN
            finding.verdict, finding.score, finding.evidence = verdict, s.score, evidence
            finding.opened_at = finding.updated_at = at
            finding.acked_at = None
            finding.alerted_at = at if history else None
            finding.reopened += 1
            counts["reopened"] += 1
        elif s.score > finding.score:
            if verdict != finding.verdict and not history:
                finding.alerted_at = None  # turned malicious: alert again
                counts["escalated"] += 1
            finding.verdict, finding.score, finding.evidence = verdict, s.score, evidence
            finding.updated_at = at
    return counts


def _acked(session: Session) -> dict[tuple[str, str], datetime]:
    return {
        (k, s): t
        for k, s, t in session.execute(
            select(Finding.kind, Finding.subject, Finding.acked_at).where(Finding.status == ACKED)
        )
        if t is not None
    }


def detect_window(
    session: Session, setup: Setup, since: datetime, until: datetime, history: bool = False
) -> tuple[Counter, int]:
    """Score one window and apply it to the findings, in the caller's transaction. Returns
    the finding counts and how many IPs were scored."""
    ctx = build_context(session, setup, since, until, _acked(session))
    scores = score(ctx, setup.weights)
    counts = apply(session, setup, ctx, scores, until, history=history)
    return counts, len({r.ip for r in ctx.rows} | set(ctx.cf_actions))


# --- LAN (docs/lan-traffic.md) --------------------------------------------------------

_LAN_FLOWS = text("""
    SELECT minute, direction, host(peer), port, proto, connections, bytes
    FROM lan_flows WHERE minute >= :since AND minute < :until
""")
_LAN_DEVICES = text("""
    SELECT host(ip), first_seen, name FROM lan_devices WHERE ip = ANY(CAST(:ips AS inet[]))
""")
_LAN_HOURLY = text("""
    SELECT proto, port, date_bin('1 hour', minute, TIMESTAMPTZ '2000-01-01 00:00+00') AS hour,
           sum(connections), coalesce(sum(bytes), 0)
    FROM lan_flows
    WHERE direction = 'in' AND minute >= :since AND minute < :until
      AND NOT peer <<= ANY(CAST(:allow AS inet[]))
    GROUP BY proto, port, hour
""")
LAN_LEARNING = timedelta(days=1)
# A flow's subject, for acknowledgements: inbound ones are LAN clients, outbound internet IPs.
_FLOW_KIND = {lan.IN: lan.LAN, lan.OUT: lan.OUTBOUND}


def build_lan_context(
    session: Session,
    setup: Setup,
    since: datetime,
    until: datetime,
    acked: dict[tuple[str, str], datetime],
) -> LanContext:
    """The window's LAN flows, leaving out allowlisted peers and an acknowledged subject's
    flows from before its acknowledgement."""
    nets = allowlist(session, setup)
    cache: dict[str, bool] = {}
    params = {"since": since, "until": until}
    flows = []
    for minute, direction, peer, port, proto, n, b in session.execute(_LAN_FLOWS, params):
        if _allowed(peer, nets, cache):
            continue
        since_ack = acked.get((_FLOW_KIND[direction], peer))
        if since_ack is not None and minute <= since_ack:
            continue
        flows.append(Flow(minute, direction, peer, port, proto, n, b))
    clients = sorted({f.peer for f in flows if f.direction == lan.IN})
    first_seen, names = {}, {}
    for ip, first, name in session.execute(_LAN_DEVICES, {"ips": clients}):
        first_seen[ip] = first
        if name:
            names[ip] = name
    remote = sorted({f.peer for f in flows if f.direction == lan.OUT})
    bad = {
        ip: [h.feed for h in found if h.kind == feeds.MALICIOUS]
        for ip, found in feeds.hits(session, remote).items()
    }
    hourly: dict[str, dict[datetime, tuple[int, int]]] = defaultdict(dict)
    hourly_params = {
        "since": since - timedelta(days=lan.SPIKE_DAYS),
        "until": until,
        "allow": [str(n) for n in nets],
    }
    for proto, port, hour, n, b in session.execute(_LAN_HOURLY, hourly_params):
        hourly[lan.port_key(proto, port)][hour.astimezone(UTC)] = (int(n), int(b))
    sensor = state.get(session, SENSOR_STATE) or {}
    first_report = sensor.get("first_report")
    return LanContext(
        since=since,
        until=until,
        flows=flows,
        config=setup.lan,
        first_seen=first_seen,
        names=names,
        learning_until=datetime.fromisoformat(first_report) + LAN_LEARNING
        if first_report
        else None,
        hourly=dict(hourly),
        feeds={ip: f for ip, f in bad.items() if f},
        port_acked={s: t for (k, s), t in acked.items() if k == lan.LAN_PORT},
    )


def _lan_activity(ctx: LanContext) -> dict[tuple[str, str], list]:
    """Per subject: first and last seen, connections, and ports (busiest first)."""
    out: dict[tuple[str, str], list] = {}
    for f in ctx.flows:
        key = (_FLOW_KIND[f.direction], f.peer)
        span = out.setdefault(key, [f.minute, f.minute, 0, Counter()])
        span[0], span[1] = min(span[0], f.minute), max(span[1], f.minute)
        span[2] += f.connections
        span[3][f.port] += f.connections
    for key, hours in ctx.hourly.items():
        inside = [h for h in hours if ctx.since <= h < ctx.until]
        if inside:
            total = sum(hours[h][0] for h in inside)
            port = int(key.partition("/")[2])
            out[(lan.LAN_PORT, key)] = [
                min(inside),
                max(inside) + timedelta(hours=1),
                total,
                Counter({port: total}),
            ]
    return out


def detect_lan_window(
    session: Session, setup: Setup, since: datetime, until: datetime
) -> tuple[Counter, int]:
    """Score one window of LAN flows and apply it to the findings. Returns the finding
    counts and how many peers were scored."""
    ctx = build_lan_context(session, setup, since, until, _acked(session))
    scores = score(ctx, setup.weights, LAN_RULES)
    activity = _lan_activity(ctx)

    def evidence(s: Score) -> dict:
        a = activity.get((s.kind, s.subject))
        return {
            "rules": s.evidence(setup.weights),
            "window": {"since": since.isoformat(), "until": until.isoformat()},
            "connections": a[2] if a else 0,
            "ports": [p for p, _ in a[3].most_common(10)] if a else [],
            "name": ctx.names.get(s.subject),
        }

    counts = apply_scores(
        session, setup, scores, {k: (v[0], v[1]) for k, v in activity.items()}, evidence, until
    )
    return counts, len({f.peer for f in ctx.flows})


def backfill_windows(earliest: datetime | None, now: datetime) -> list[tuple[datetime, datetime]]:
    """The day-long windows before the live one, oldest first, covering stored traffic."""
    if earliest is None:
        return []
    out = []
    until = now - WINDOW
    while until > earliest:
        out.append((until - WINDOW, until))
        until -= WINDOW
    return out[::-1]


async def run(settings: Settings, now: datetime | None = None) -> None:
    now = now or datetime.now(UTC)
    try:
        setup = Setup(settings)
    except ValueError as exc:
        health.record("detection", "error", str(exc))
        return
    Session_ = get_sessionmaker()
    with Session_() as session:
        done = state.get(session, STATE)
        earliest = session.scalar(text("SELECT min(minute) FROM requests"))
    if done is None:
        windows = backfill_windows(earliest, now)
        for since, until in windows:
            with Session_() as session, session.begin():
                detect_window(session, setup, since, until, history=True)
        if windows:
            log.info("detection: scored %d past days", len(windows))
    with Session_() as session, session.begin():
        counts, scored = detect_window(session, setup, now - WINDOW, now)
        state.put(session, STATE, {"last_run": now.isoformat()})
    lan_scored = 0
    if settings.sensor_token is not None:
        with Session_() as session, session.begin():
            lan_counts, lan_scored = detect_lan_window(session, setup, now - WINDOW, now)
        counts.update(lan_counts)
    if counts:
        log.info("detection: %s", dict(counts))

    with Session_() as session:
        open_by_verdict = dict(
            session.execute(
                text("SELECT verdict, count(*) FROM findings WHERE status = 'open' GROUP BY 1")
            ).all()
        )
    total = sum(open_by_verdict.values())
    malicious = open_by_verdict.get("malicious", 0)
    health.record(
        "detection",
        "ok",
        f"{total:,} open finding{'' if total == 1 else 's'} ({malicious:,} malicious). "
        f"Scored {scored:,} IPs from the last 24 hours"
        + (f", and {lan_scored:,} LAN peers." if settings.sensor_token is not None else "."),
        details={"open": open_by_verdict, "scored": scored, "lan_scored": lan_scored, **counts},
    )
