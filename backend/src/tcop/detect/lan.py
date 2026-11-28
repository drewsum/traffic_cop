"""Detection rules for LAN traffic from the conntrack sensor (docs/lan-traffic.md).

There's no URL, user agent or country on the LAN, so these work on connections alone:
which client, which NAS port, how many, how many bytes. Like the internet rules they never
touch the database; ``LanContext`` holds everything they need.

Subjects: ``lan`` (a LAN client's IP), ``lan_port`` (a NAS port, ``tcp/445``) for a spike,
and ``outbound`` (an internet address the NAS connected to).
"""

from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from tcop.detect.rules import BURST, Hit, _peak, _plural

LAN = "lan"
LAN_PORT = "lan_port"
OUTBOUND = "outbound"

IN = "in"
OUT = "out"

# Ports where a burst of connections means someone is trying passwords.
LOGIN_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    139: "SMB",
    445: "SMB",
    873: "rsync",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
}


@dataclass(frozen=True)
class Flow:
    """One ``lan_flows`` row: connections in one minute between the NAS and ``peer``."""

    minute: datetime
    direction: str  # in | out
    peer: str
    port: int
    proto: str
    connections: int
    bytes: int | None = None


@dataclass
class LanConfig:
    port_scan_threshold: int = 15
    brute_force_threshold: int = 30
    spike_factor: float = 5.0
    login_ports: dict[int, str] = field(default_factory=lambda: dict(LOGIN_PORTS))


@dataclass
class LanContext:
    since: datetime
    until: datetime
    flows: list[Flow]
    config: LanConfig = field(default_factory=LanConfig)
    # LAN client -> when the sensor first saw it, and its reverse DNS name.
    first_seen: dict[str, datetime] = field(default_factory=dict)
    names: dict[str, str] = field(default_factory=dict)
    # New devices count only after the sensor's first day (until then, everything's new).
    learning_until: datetime | None = None
    # "tcp/445" -> hour (UTC) -> (connections, bytes): the window and the 7 days before it.
    hourly: dict[str, dict[datetime, tuple[int, int]]] = field(default_factory=dict)
    # Outbound peer -> the malicious feeds it's on.
    feeds: dict[str, list[str]] = field(default_factory=dict)
    # Ports whose spike finding was acknowledged, and when: older hours don't count.
    port_acked: dict[str, datetime] = field(default_factory=dict)

    def inbound(self) -> list[Flow]:
        return [f for f in self.flows if f.direction == IN]

    def label(self, ip: str) -> str:
        name = self.names.get(ip)
        return f"{name} ({ip})" if name else ip


LanRule = Callable[[LanContext], Iterable[Hit]]


def port_key(proto: str, port: int) -> str:
    return f"{proto}/{port}"


def _by_peer(flows: Iterable[Flow]) -> dict[str, list[Flow]]:
    out: dict[str, list[Flow]] = defaultdict(list)
    for f in flows:
        out[f.peer].append(f)
    return out


# --- lan_new_device -----------------------------------------------------------------------

NEW_DEVICE_POINTS = 10


def lan_new_device(ctx: LanContext) -> Iterable[Hit]:
    """A LAN client the sensor has never seen before connects to the NAS. Low points:
    usually a new phone or laptop, worth a look with anything else."""
    if ctx.learning_until is None:
        return
    for ip, flows in _by_peer(ctx.inbound()).items():
        first = ctx.first_seen.get(ip)
        if first is None or not (ctx.since <= first < ctx.until) or first < ctx.learning_until:
            continue
        ports = sorted({f.port for f in flows})
        yield Hit(
            "lan_new_device",
            LAN,
            ip,
            NEW_DEVICE_POINTS,
            f"New device on the LAN: {ctx.label(ip)}, first connected "
            f"{first:%Y-%m-%d %H:%M} UTC to port{'' if len(ports) == 1 else 's'} "
            + ", ".join(map(str, ports[:5])),
            {"first_seen": first.isoformat(), "ports": ports[:20], "name": ctx.names.get(ip)},
        )


# --- lan_port_scan ------------------------------------------------------------------------


def lan_port_scan(ctx: LanContext) -> Iterable[Hit]:
    """One LAN client touching many different NAS ports within 10 minutes."""
    threshold = ctx.config.port_scan_threshold
    for ip, flows in _by_peer(ctx.inbound()).items():
        first: dict[tuple[str, int], datetime] = {}
        for f in flows:
            key = (f.proto, f.port)
            if key not in first or f.minute < first[key]:
                first[key] = f.minute
        if len(first) < threshold:
            continue
        peak, at = _peak([(t, 1) for t in first.values()], BURST)
        if peak < threshold:
            continue
        yield Hit(
            "lan_port_scan",
            LAN,
            ip,
            100 if peak >= 5 * threshold else 60,
            f"{ctx.label(ip)} touched {_plural(peak, 'different NAS port')} within 10 minutes",
            {
                "ports_touched": peak,
                "at": at.isoformat() if at else None,
                "sample": sorted(p for _, p in first)[:20],
            },
        )


# --- lan_brute_force ----------------------------------------------------------------------


def lan_brute_force(ctx: LanContext) -> Iterable[Hit]:
    """Many connections from one LAN client to a login port (SSH, SMB, RDP, ...) within 10
    minutes: each password guess is usually a new connection."""
    threshold = ctx.config.brute_force_threshold
    login = ctx.config.login_ports
    tries: dict[tuple[str, int], list[tuple[datetime, int]]] = defaultdict(list)
    for f in ctx.inbound():
        if f.port in login and f.proto == "tcp":
            tries[(f.peer, f.port)].append((f.minute, f.connections))
    worst: dict[str, tuple[int, int, datetime | None]] = {}
    for (ip, port), events in tries.items():
        peak, at = _peak(events, BURST)
        if peak >= threshold and peak > worst.get(ip, (0,))[0]:
            worst[ip] = (peak, port, at)
    for ip, (peak, port, at) in worst.items():
        yield Hit(
            "lan_brute_force",
            LAN,
            ip,
            100 if peak >= 5 * threshold else 60,
            f"{ctx.label(ip)} opened {_plural(peak, 'connection')} to {login[port]} "
            f"(port {port}) within 10 minutes",
            {
                "port": port,
                "service": login[port],
                "connections": peak,
                "at": at.isoformat() if at else None,
            },
        )


# --- lan_spike ----------------------------------------------------------------------------

SPIKE_POINTS = 40
SPIKE_MIN_CONNECTIONS = 500  # an hour this quiet is never a spike
SPIKE_MIN_BYTES = 2 * 1024**3
SPIKE_DAYS = 7
SPIKE_MIN_DAYS = 3


def lan_spike_hours(ctx: LanContext, key: str) -> list[dict]:
    hours = ctx.hourly.get(key, {})
    days_seen = {h.date() for h in hours}
    acked = ctx.port_acked.get(key)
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
        if (n >= SPIKE_MIN_CONNECTIONS and n >= factor * base_n) or (
            b >= SPIKE_MIN_BYTES and b >= factor * base_b
        ):
            out.append(
                {
                    "hour": hour.isoformat(),
                    "connections": n,
                    "baseline_connections": round(base_n, 1),
                    "bytes": b,
                    "baseline_bytes": round(base_b),
                }
            )
    return out


def lan_spike(ctx: LanContext) -> Iterable[Hit]:
    """A NAS port getting far more LAN connections or bytes than usual for that hour of
    the day (a port finding). Needs 3 days of history."""
    for key in ctx.hourly:
        spikes = lan_spike_hours(ctx, key)
        if not spikes:
            continue
        proto, _, port = key.partition("/")
        for spike in spikes:  # who it was
            start = datetime.fromisoformat(spike["hour"])
            peers: dict[str, int] = defaultdict(int)
            for f in ctx.inbound():
                if (f.proto, str(f.port)) == (
                    proto,
                    port,
                ) and start <= f.minute < start + timedelta(hours=1):
                    peers[f.peer] += f.connections
            top = sorted(peers.items(), key=lambda kv: -kv[1])[:3]
            spike["top_clients"] = [{"ip": ip, "connections": n} for ip, n in top]
        top = max(spikes, key=lambda s: s["connections"] / max(s["baseline_connections"], 1))
        yield Hit(
            "lan_spike",
            LAN_PORT,
            key,
            SPIKE_POINTS,
            f"{_plural(top['connections'], 'connection')} to {key} in the hour from "
            f"{top['hour'][11:16]} UTC, against a usual {top['baseline_connections']:,.0f}",
            {"hours": spikes[:24]},
        )


# --- outbound_bad_ip ----------------------------------------------------------------------

OUTBOUND_POINTS = 60  # one malicious feed: suspicious
OUTBOUND_EXTRA = 40  # each more
OUTBOUND_CAP = 100


def outbound_bad_ip(ctx: LanContext) -> Iterable[Hit]:
    """The NAS (or one of its containers) connected out to an IP on a malicious threat
    feed: a possible sign of compromise, or of a torrent peer."""
    for ip, flows in _by_peer(f for f in ctx.flows if f.direction == OUT).items():
        listed = ctx.feeds.get(ip)
        if not listed:
            continue
        ports = sorted({f.port for f in flows})
        connections = sum(f.connections for f in flows)
        yield Hit(
            "outbound_bad_ip",
            OUTBOUND,
            ip,
            min(OUTBOUND_POINTS + OUTBOUND_EXTRA * (len(listed) - 1), OUTBOUND_CAP),
            f"The NAS connected to {ip} (on {', '.join(listed)}): "
            f"{_plural(connections, 'connection')} to port{'' if len(ports) == 1 else 's'} "
            + ", ".join(map(str, ports[:5])),
            {"feeds": listed, "ports": ports[:20], "connections": connections},
        )


LAN_RULES: dict[str, LanRule] = {
    "lan_new_device": lan_new_device,
    "lan_port_scan": lan_port_scan,
    "lan_brute_force": lan_brute_force,
    "lan_spike": lan_spike,
    "outbound_bad_ip": outbound_bad_ip,
}
