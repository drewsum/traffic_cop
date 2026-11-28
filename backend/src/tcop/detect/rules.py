"""Detection rules: each looks at a window of traffic (and what's known about the IPs in it)
and gives points to the IPs, or hostnames, that look hostile, with the evidence.

A rule is a function ``rule(ctx) -> Iterable[Hit]``. Rules never touch the database: the
``Context`` holds everything they need, so they're tested with plain fixture rows.
"""

import re
from collections import Counter, defaultdict, deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from urllib.parse import unquote

IP = "ip"
HOST = "host"


@dataclass(frozen=True)
class Row:
    """One ``requests`` bucket: requests from one IP for one path in one minute."""

    ip: str
    minute: datetime
    host: str
    path: str
    method: str
    status: int
    ua: str
    count: int
    country: str | None = None
    bytes_out: int = 0


@dataclass(frozen=True)
class Hit:
    rule: str
    kind: str  # ip | host
    subject: str  # the IP or hostname
    points: float
    summary: str  # one line for people
    details: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Probe:
    name: str
    pattern: re.Pattern
    points: int


@dataclass
class Config:
    home_countries: frozenset[str] = frozenset()
    probes: tuple[Probe, ...] = ()
    brute_force_threshold: int = 10
    enumeration_threshold: int = 20
    spike_factor: float = 5.0


@dataclass
class Context:
    since: datetime
    until: datetime
    rows: list[Row]
    config: Config = field(default_factory=Config)
    # ip -> malicious feeds it's on
    feeds: dict[str, list[str]] = field(default_factory=dict)
    # ip -> (AbuseIPDB confidence, reports)
    abuse: dict[str, tuple[int, int]] = field(default_factory=dict)
    # ip -> Cloudflare security actions against it (block, managed_challenge, ...)
    cf_actions: dict[str, Counter] = field(default_factory=dict)
    # Hostnames with an ingress rule (``*.example.com`` wildcards allowed); None: unknown,
    # so the unknown_host rule stays quiet.
    ingress: list[str] | None = None
    # (host, country) pairs seen before the window, and when each host was first seen.
    seen_before: set[tuple[str, str]] = field(default_factory=set)
    host_first_seen: dict[str, datetime] = field(default_factory=dict)
    # host -> hour (UTC) -> (requests, bytes out): the window and the 7 days before it.
    hourly: dict[str, dict[datetime, tuple[int, int]]] = field(default_factory=dict)
    # Hostnames whose spike finding was acknowledged, and when: older hours don't count.
    host_acked: dict[str, datetime] = field(default_factory=dict)


Rule = Callable[[Context], Iterable[Hit]]


def _by_ip(rows: Iterable[Row]) -> dict[str, list[Row]]:
    out: dict[str, list[Row]] = defaultdict(list)
    for r in rows:
        out[r.ip].append(r)
    return out


def _plural(n: int, word: str) -> str:
    return f"{n:,} {word}{'' if n == 1 else 's'}"


# --- feed_hit -----------------------------------------------------------------------------

FEED_POINTS = 40  # the first malicious feed
FEED_EXTRA = 20  # each more
ABUSE_POINTS = ((90, 60), (50, 40), (25, 20))  # AbuseIPDB confidence -> points
FEED_CAP = 100


def feed_hit(ctx: Context) -> Iterable[Hit]:
    """The IP is on a malicious threat feed, or AbuseIPDB is confident it's abusive."""
    for ip in {r.ip for r in ctx.rows}:
        listed = ctx.feeds.get(ip, [])
        score, reports = ctx.abuse.get(ip, (0, 0))
        points = 0
        parts = []
        if listed:
            points += FEED_POINTS + FEED_EXTRA * (len(listed) - 1)
            parts.append(f"on {', '.join(listed)}")
        abuse = next((p for at, p in ABUSE_POINTS if score >= at), 0)
        if abuse:
            points += abuse
            parts.append(f"AbuseIPDB {score}% confidence ({_plural(reports, 'report')})")
        if points:
            yield Hit(
                "feed_hit",
                IP,
                ip,
                min(points, FEED_CAP),
                "Known bad IP: " + "; ".join(parts),
                {"feeds": listed, "abuse_score": score or None, "abuse_reports": reports or None},
            )


# --- scanner_ua ---------------------------------------------------------------------------

# (points, what it is, pattern). Matched case-insensitively anywhere in the user agent; an IP
# gets the points of its worst user agent.
SCANNER_UAS: tuple[tuple[int, str, re.Pattern], ...] = tuple(
    (points, label, re.compile(pattern, re.I))
    for points, label, pattern in (
        (
            100,
            "attack tool",
            r"sqlmap|nikto|nuclei|wpscan|joomscan|droopescan|hydra|acunetix|netsparker|invicti"
            r"|dirbuster|gobuster|\bdirb/|\bffuf\b|fuzz faster u fool|wfuzz|feroxbuster|jorgee"
            r"|zmeu|morfeus|w3af|arachni|skipfish|commix|xsstrike|havij|fimap|openvas|nessus"
            r"|burp(suite|collaborator)|jaeles|xray/|\bawvs\b",
        ),
        (60, "port or web scanner", r"masscan|nmap|zgrab|whatweb|httprobe|projectdiscovery"),
        (
            40,
            "internet survey scanner",
            r"censys|shodan|expanse|palo alto networks|internet-measurement|binaryedge|leakix"
            r"|l9explore|l9tcpid|l9scan|odin\.io|modatscanner|onyphe|criminalip|stretchoid"
            r"|internetcensus|zoomeye|fofa|netcraft|researchscan|recyber|intrinsec|visionheight"
            r"|ipip\.net|threatbook|scaninfo|keycdn-tools|probe-image-size|bitsightbot",
        ),
        (
            10,
            "script or library, not a browser",
            r"^(python-requests|python-urllib|python-httpx|aiohttp|go-http-client|curl/|wget/"
            r"|libwww-perl|java/|okhttp|axios/|node-fetch|undici|scrapy|colly|ruby|php/|lwp::)",
        ),
    )
)
EMPTY_UA_POINTS = 10


def classify_ua(ua: str) -> tuple[int, str] | None:
    """(points, what it is) for a scanner or non-browser user agent, else None."""
    if ua.strip() in ("", "-"):
        return EMPTY_UA_POINTS, "no user agent"
    for points, label, pattern in SCANNER_UAS:
        if pattern.search(ua):
            return points, label
    return None


def scanner_ua(ctx: Context) -> Iterable[Hit]:
    """User agents of attack tools, port scanners and internet survey scanners; a little for
    scripts and empty ones."""
    for ip, rows in _by_ip(ctx.rows).items():
        found: dict[str, tuple[int, str]] = {}
        for ua in {r.ua for r in rows}:
            if (c := classify_ua(ua)) is not None:
                found[ua] = c
        if not found:
            continue
        worst_ua, (points, label) = max(found.items(), key=lambda kv: kv[1][0])
        yield Hit(
            "scanner_ua",
            IP,
            ip,
            points,
            f"User agent of a {label}: {worst_ua[:80] or '(empty)'}",
            {"user_agents": sorted(found)[:10], "kind": label},
        )


# --- exploit_path -------------------------------------------------------------------------


def _probe(name: str, pattern: str, points: int) -> Probe:
    return Probe(name, re.compile(pattern, re.I), points)


# Paths nobody legitimate asks a home server for. Each kind counts once per IP, however many
# paths of it were asked for; the kinds add up.
PROBES: tuple[Probe, ...] = (
    _probe("dotenv", r"/\.env(\.[\w-]+)?(/|$)", 40),
    _probe("vcs", r"/\.(git|svn|hg|bzr)(/|$)", 40),
    _probe(
        "secret_files",
        r"/\.(aws|ssh|docker|kube|npmrc|pgpass|bash_history|htpasswd|htaccess|ds_store)(/|$)"
        r"|/id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$|/\.vscode/sftp\.json$",
        50,
    ),
    _probe(
        "config_files",
        r"/(wp-config\.php[\w.~-]*|configuration\.php|docker-compose\.ya?ml|sftp-config\.json"
        r"|credentials(\.json)?|secrets?\.(json|ya?ml)|config\.php\.(bak|old|save)|web\.config)$",
        40,
    ),
    _probe(
        "backups",
        r"/(backup|dump|db|database|site|www|wwwroot|htdocs|public_html)\."
        r"(sql|sql\.gz|zip|tar|tar\.gz|tgz|bak|7z|rar)$",
        30,
    ),
    _probe(
        "wordpress",
        r"/(wp-login\.php|wp-admin|wp-includes|wp-content|xmlrpc\.php|wp-json/wp/v2/users)",
        25,
    ),
    _probe("db_admin", r"/(phpmyadmin|pma|myadmin|mysqladmin|adminer)[\w.-]*(/|$)", 30),
    _probe(
        "php_shells",
        r"/(phpinfo|info|test|shell|cmd|c99|r57|wso|alfa|up|upload|uploader|x|xx|bypass"
        r"|webshell|wp-sh|sh|mini|bak|lock360|about|radio|inputs|goat\d*)\.php$",
        30,
    ),
    _probe("phpunit", r"vendor/phpunit|eval-stdin\.php", 60),
    _probe("cgi_bin", r"/cgi-bin/", 30),
    _probe(
        "traversal",
        r"\.\./|\.\.\\|/etc/(passwd|shadow|hosts)|/proc/self/|win\.ini|boot\.ini",
        60,
    ),
    _probe(
        "injection",
        r"\$\{jndi:|\$\{\$\{|<script|union(\s|\+|/\*\*/)+(all\s+)?select|/bin/(ba)?sh"
        r"|\b(wget|curl)\s+https?:|;\s*(wget|curl|chmod|rm|sh)\b|\|\s*sh\b|`|\$\("
        r"|base64_decode|allow_url_include|auto_prepend_file|php://input",
        80,
    ),
    _probe("spring_actuator", r"/actuator(/|$)", 30),
    _probe(
        "router_exploits",
        r"/(boaform|gponform|hnap1|setup\.cgi|goform/|tmunblock\.cgi|apply\.cgi|picsdesc\.xml"
        r"|ctrlt/|mgmt/tm/|cgi/wapi|shell\?|device\.rsp|currentsetting\.htm)",
        50,
    ),
    _probe(
        "vpn_appliances",
        r"/(remote/fgt_lang|dana-na/|\+cscoe\+|global-protect/|ssl-vpn/|owa/auth"
        r"|autodiscover/autodiscover\.xml|ecp/default\.flt|aspera/faspex)",
        40,
    ),
    _probe(
        "admin_consoles",
        r"/(manager/html|solr/admin|jmx-console|web-console|_ignition/|telescope/requests"
        r"|debug/default/view|druid/index\.html|nacos/|geoserver/web|jenkins/script|hudson/)",
        30,
    ),
    _probe("docker_api", r"^/(v1\.\d+/)?containers/json", 50),
    _probe("server_status", r"/server-(status|info)$", 20),
)


def parse_extra_probes(value: str) -> tuple[Probe, ...]:
    """TCOP_EXTRA_PROBE_PATHS: comma separated regular expressions (matched anywhere in the
    path, ignoring case), each with optional points after ``=`` (default 30). Raises
    ValueError naming what's wrong."""
    out = []
    for i, entry in enumerate(p.strip() for p in value.split(",")):
        if not entry:
            continue
        pattern, points = entry, 30
        head, sep, tail = entry.rpartition("=")
        if sep and tail.strip().isdigit():
            pattern, points = head.strip(), int(tail)
        try:
            out.append(_probe(f"custom_{i + 1}", pattern, points))
        except re.error as exc:
            raise ValueError(f"bad TCOP_EXTRA_PROBE_PATHS pattern {pattern!r}: {exc}") from exc
    return tuple(out)


def normalize_path(path: str) -> str:
    """Percent-decoded twice (probes often double-encode ``../``)."""
    return unquote(unquote(path))


def match_probes(path: str, probes: Iterable[Probe]) -> list[Probe]:
    decoded = normalize_path(path)
    return [p for p in probes if p.pattern.search(decoded)]


def exploit_path(ctx: Context) -> Iterable[Hit]:
    """Requests for exploit and probe paths: ``/.env``, ``/.git/``, WordPress, router and
    VPN exploits, traversal and injection."""
    probes = PROBES + ctx.config.probes
    cache: dict[str, list[Probe]] = {}
    for ip, rows in _by_ip(ctx.rows).items():
        kinds: dict[str, Probe] = {}
        paths: dict[str, list[str]] = defaultdict(list)
        requests = 0
        for r in rows:
            if r.path not in cache:
                cache[r.path] = match_probes(r.path, probes)
            if cache[r.path]:
                requests += r.count
            for probe in cache[r.path]:
                kinds[probe.name] = probe
                if r.path not in paths[probe.name]:
                    paths[probe.name].append(r.path)
        if not kinds:
            continue
        points = sum(p.points for p in kinds.values())
        sample = [p for name in kinds for p in paths[name][:3]][:10]
        yield Hit(
            "exploit_path",
            IP,
            ip,
            points,
            f"Probed for {', '.join(kinds)} ({_plural(requests, 'request')}), e.g. {sample[0]}",
            {"kinds": sorted(kinds), "paths": sample, "requests": requests},
        )


# --- brute_force and enumeration ----------------------------------------------------------

BURST = timedelta(minutes=10)


def _peak(events: list[tuple[datetime, int]], span: timedelta) -> tuple[int, datetime | None]:
    """The most events (summed weights) within any ``span``, and where that run starts."""
    events.sort()
    best, at, total = 0, None, 0
    window: deque[tuple[datetime, int]] = deque()
    for t, n in events:
        window.append((t, n))
        total += n
        while t - window[0][0] >= span:
            total -= window.popleft()[1]
        if total > best:
            best, at = total, window[0][0]
    return best, at


def brute_force(ctx: Context) -> Iterable[Hit]:
    """Many 401/403 responses on one hostname from one IP within 10 minutes."""
    threshold = ctx.config.brute_force_threshold
    denied: dict[tuple[str, str], list[tuple[datetime, int]]] = defaultdict(list)
    for r in ctx.rows:
        if r.status in (401, 403):
            denied[(r.ip, r.host)].append((r.minute, r.count))
    worst: dict[str, tuple[int, str, datetime | None]] = {}
    for (ip, host), events in denied.items():
        peak, at = _peak(events, BURST)
        if peak >= threshold and peak > worst.get(ip, (0,))[0]:
            worst[ip] = (peak, host, at)
    for ip, (peak, host, at) in worst.items():
        yield Hit(
            "brute_force",
            IP,
            ip,
            100 if peak >= 5 * threshold else 60,
            f"{_plural(peak, 'denied request')} (401/403) on {host} within 10 minutes",
            {"host": host, "denied": peak, "at": at.isoformat() if at else None},
        )


def enumeration(ctx: Context) -> Iterable[Hit]:
    """Many distinct paths answered 404 for one IP within 10 minutes: guessing URLs."""
    threshold = ctx.config.enumeration_threshold
    misses: dict[str, dict[tuple[str, str], datetime]] = defaultdict(dict)
    for r in ctx.rows:
        if r.status == 404:
            key = (r.host, r.path)
            first = misses[r.ip].get(key)
            if first is None or r.minute < first:
                misses[r.ip][key] = r.minute
    for ip, paths in misses.items():
        if len(paths) < threshold:
            continue
        peak, at = _peak([(t, 1) for t in paths.values()], BURST)
        if peak < threshold:
            continue
        yield Hit(
            "enumeration",
            IP,
            ip,
            80 if peak >= 5 * threshold else 40,
            f"{_plural(peak, 'different path')} not found (404) within 10 minutes",
            {
                "paths_404": peak,
                "at": at.isoformat() if at else None,
                "sample": sorted(p for _, p in paths)[:10],
            },
        )


# --- geo ----------------------------------------------------------------------------------

AWAY_POINTS = 10
NEW_COUNTRY_POINTS = 10
# A hostname needs this much history before a "first visit from a country" means anything.
HISTORY_NEEDED = timedelta(days=3)
NO_COUNTRY = {None, "", "XX"}


def geo(ctx: Context) -> Iterable[Hit]:
    """A country outside TCOP_HOME_COUNTRIES, or the first visit from a country to a
    hostname. Low points: context for the other rules."""
    home = ctx.config.home_countries
    for ip, rows in _by_ip(ctx.rows).items():
        countries = {r.country for r in rows} - NO_COUNTRY
        if not countries:
            continue
        points = 0
        parts = []
        details: dict = {"countries": sorted(countries)}
        away = sorted(c for c in countries if c not in home) if home else []
        if away:
            points += AWAY_POINTS
            parts.append(f"from {', '.join(away)}, outside {', '.join(sorted(home))}")
        new = sorted(
            {
                (r.host, r.country)
                for r in rows
                if r.country not in NO_COUNTRY
                and (r.host, r.country) not in ctx.seen_before
                and r.host in ctx.host_first_seen
                and ctx.since - ctx.host_first_seen[r.host] >= HISTORY_NEEDED
            }
        )
        if new:
            points += NEW_COUNTRY_POINTS
            parts.append("first visit to " + ", ".join(f"{h} from {c}" for h, c in new[:3]))
            details["first_visits"] = [{"host": h, "country": c} for h, c in new[:10]]
        if points:
            yield Hit("geo", IP, ip, points, "Visiting " + "; ".join(parts), details)


# --- volume_spike -------------------------------------------------------------------------

SPIKE_POINTS = 40
SPIKE_MIN_REQUESTS = 1000  # an hour this quiet is never a spike, whatever the baseline
SPIKE_MIN_BYTES = 500 * 1024**2
SPIKE_DAYS = 7
SPIKE_MIN_DAYS = 3  # baseline days with traffic needed before the rule fires


def spike_hours(ctx: Context, host: str) -> list[dict]:
    """The complete hours in the window when ``host`` had far more requests or bytes than
    the same hour on the previous days."""
    hours = ctx.hourly.get(host, {})
    days_seen = {h.date() for h in hours}
    acked = ctx.host_acked.get(host)
    factor = ctx.config.spike_factor
    out = []
    for hour, (n, b) in sorted(hours.items()):
        if hour < ctx.since or hour + timedelta(hours=1) > ctx.until:
            continue
        if acked is not None and hour < acked:
            continue
        before = [hour - timedelta(days=d) for d in range(1, SPIKE_DAYS + 1)]
        base_days = [h for h in before if h.date() in days_seen]
        if len(base_days) < SPIKE_MIN_DAYS:
            continue
        base_n = sum(hours.get(h, (0, 0))[0] for h in base_days) / len(base_days)
        base_b = sum(hours.get(h, (0, 0))[1] for h in base_days) / len(base_days)
        by_requests = n >= SPIKE_MIN_REQUESTS and n >= factor * base_n
        by_bytes = b >= SPIKE_MIN_BYTES and b >= factor * base_b
        if by_requests or by_bytes:
            out.append(
                {
                    "hour": hour.isoformat(),
                    "requests": n,
                    "baseline_requests": round(base_n, 1),
                    "bytes": b,
                    "baseline_bytes": round(base_b),
                }
            )
    return out


def volume_spike(ctx: Context) -> Iterable[Hit]:
    """A hostname getting far more requests or bytes than usual for that hour of the day (a
    hostname finding, not an IP one). Needs 3 days of history."""
    for host in ctx.hourly:
        spikes = spike_hours(ctx, host)
        if not spikes:
            continue
        top = max(spikes, key=lambda s: s["requests"] / max(s["baseline_requests"], 1))
        for spike in spikes:  # who it was
            start = datetime.fromisoformat(spike["hour"])
            ips: Counter = Counter()
            for r in ctx.rows:
                if r.host == host and start <= r.minute < start + timedelta(hours=1):
                    ips[r.ip] += r.count
            spike["top_ips"] = [{"ip": ip, "requests": n} for ip, n in ips.most_common(3)]
        yield Hit(
            "volume_spike",
            HOST,
            host,
            SPIKE_POINTS,
            f"{_plural(top['requests'], 'request')} in the hour from {top['hour'][11:16]} UTC, "
            f"against a usual {top['baseline_requests']:,.0f}",
            {"hours": spikes[:24]},
        )


# --- unknown_host and cf_blocked ----------------------------------------------------------

UNKNOWN_HOST_POINTS = 20


def host_known(host: str, ingress: Iterable[str]) -> bool:
    for name in ingress:
        if name == host or (name.startswith("*.") and host.endswith(name[1:])):
            return True
    return False


def unknown_host(ctx: Context) -> Iterable[Hit]:
    """Requests for a hostname with no tunnel ingress rule: old names from certificate
    logs, or guessing."""
    if not ctx.ingress:
        return
    for ip, rows in _by_ip(ctx.rows).items():
        unknown = sorted({r.host for r in rows if not host_known(r.host, ctx.ingress)})
        if unknown:
            yield Hit(
                "unknown_host",
                IP,
                ip,
                UNKNOWN_HOST_POINTS,
                f"Asked for {', '.join(unknown[:3])}, which no tunnel serves",
                {"hosts": unknown[:10]},
            )


CF_BLOCKED_POINTS = 10
# Actions that let the request through anyway.
CF_PASSIVE = {"log", "allow", "skip", "bypass", "none", "unknown"}


def cf_blocked(ctx: Context) -> Iterable[Hit]:
    """Cloudflare already blocked or challenged the IP: context, low points."""
    for ip, actions in ctx.cf_actions.items():
        acted = {a: n for a, n in actions.items() if a.lower() not in CF_PASSIVE}
        if acted:
            yield Hit(
                "cf_blocked",
                IP,
                ip,
                CF_BLOCKED_POINTS,
                "Cloudflare acted on it: "
                + ", ".join(f"{a} x{n}" for a, n in sorted(acted.items())),
                {"actions": acted},
            )


RULES: dict[str, Rule] = {
    "feed_hit": feed_hit,
    "scanner_ua": scanner_ua,
    "exploit_path": exploit_path,
    "brute_force": brute_force,
    "enumeration": enumeration,
    "geo": geo,
    "volume_spike": volume_spike,
    "unknown_host": unknown_host,
    "cf_blocked": cf_blocked,
}
