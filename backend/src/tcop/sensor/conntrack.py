"""Parsing ``conntrack -E`` events and turning them into per-minute flow counts (no I/O).

The sensor runs ``conntrack -E -e NEW,DESTROY``, which prints one line per event from the
kernel's connection tracking over netlink, e.g.::

        [NEW] tcp      6 120 SYN_SENT src=192.0.2.50 dst=192.0.2.10 sport=51234 dport=445 ...
    [DESTROY] tcp      6 src=192.0.2.50 dst=192.0.2.10 sport=51234 dport=445 packets=12
              bytes=2345 src=192.0.2.10 dst=192.0.2.50 sport=445 dport=51234 packets=10
              bytes=34567 [ASSURED]

The first src/dst/sport/dport are the original direction (who opened it); packets/bytes
appear only when ``net.netfilter.nf_conntrack_acct`` is on, once per direction. A
connection is counted on NEW, its bytes on DESTROY (so a long download's bytes land in the
minute it ended).
"""

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime

IN = "in"  # a LAN client connecting to the NAS
OUT = "out"  # the NAS (or one of its containers) connecting to the internet
PROTOS = {"tcp", "udp"}

Address = ipaddress.IPv4Address | ipaddress.IPv6Address
Network = ipaddress.IPv4Network | ipaddress.IPv6Network

# The default TCOP_SENSOR_SUBNETS: private IPv4 and IPv6 unique-local and link-local.
DEFAULT_SUBNETS = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7,fe80::/10"


@dataclass(frozen=True)
class Event:
    kind: str  # NEW | DESTROY
    proto: str  # tcp | udp
    src: Address
    dst: Address
    sport: int
    dport: int
    bytes: int | None = None  # both directions; None without accounting


def parse_event(line: str) -> Event | None:
    """One ``conntrack -E`` line, or None for anything else (other protocols, banners,
    ``-o timestamp``/``-o extended`` prefixes are fine)."""
    tokens = line.split()
    kind = next((t[1:-1] for t in tokens if t in ("[NEW]", "[DESTROY]")), None)
    if kind is None:
        return None
    proto = next((t for t in tokens if t in PROTOS), None)
    if proto is None:
        return None
    first: dict[str, str] = {}
    counted: list[int] = []
    for token in tokens:
        key, sep, value = token.partition("=")
        if not sep:
            continue
        if key == "bytes":
            if value.isdigit():
                counted.append(int(value))
        elif key not in first:
            first[key] = value
    try:
        return Event(
            kind=kind,
            proto=proto,
            src=ipaddress.ip_address(first["src"]),
            dst=ipaddress.ip_address(first["dst"]),
            sport=int(first["sport"]),
            dport=int(first["dport"]),
            bytes=sum(counted[:2]) if counted else None,
        )
    except (KeyError, ValueError):
        return None


def parse_subnets(value: str) -> list[Network]:
    """TCOP_SENSOR_SUBNETS: comma separated CIDRs. Raises ValueError naming a bad one."""
    out = []
    for part in (p.strip() for p in value.split(",")):
        if not part:
            continue
        try:
            out.append(ipaddress.ip_network(part, strict=False))
        except ValueError as exc:
            raise ValueError(f"bad TCOP_SENSOR_SUBNETS entry {part!r}: {exc}") from exc
    return out


@dataclass
class Addresses:
    """What the sensor knows about the host: its own addresses (on real interfaces), the
    networks of its container bridges, and which clients count as LAN."""

    nas: set[Address] = field(default_factory=set)
    containers: list[Network] = field(default_factory=list)
    lan: list[Network] = field(default_factory=list)

    def in_container_net(self, ip: Address) -> bool:
        return any(ip in n for n in self.containers)

    def is_lan(self, ip: Address) -> bool:
        return any(ip in n for n in self.lan)


def classify(event: Event, addrs: Addresses) -> tuple[str, Address, int] | None:
    """(direction, peer, port) for a flow worth keeping, else None.

    Inbound: a LAN client (in TCOP_SENSOR_SUBNETS, not the NAS or a container) to one of
    the NAS's own addresses; the port is the NAS's. Outbound: the NAS or a container to a
    public address; the port is the remote one. Container-to-container and NAS-to-LAN
    traffic is ignored."""
    src, dst = event.src, event.dst
    from_nas = src in addrs.nas or addrs.in_container_net(src)
    if dst in addrs.nas and not from_nas and addrs.is_lan(src):
        return IN, src, event.dport
    if from_nas and dst.is_global:
        return OUT, dst, event.dport
    return None


@dataclass
class Bucket:
    connections: int = 0
    bytes: int | None = None


Key = tuple[str, str, str, int, str]  # minute (ISO), direction, peer, port, proto


@dataclass
class Aggregator:
    """Flows per minute x direction x peer x port x protocol, until they're sent."""

    outbound: bool = True
    max_keys: int = 200_000
    buckets: dict[Key, Bucket] = field(default_factory=dict)
    events: int = 0  # every event read, kept or not
    kept: int = 0
    dropped: int = 0  # flows lost because the buffer was full (the API was unreachable)

    def add(self, event: Event, addrs: Addresses, at: datetime) -> None:
        self.events += 1
        found = classify(event, addrs)
        if found is None:
            return
        direction, peer, port = found
        if direction == OUT and not self.outbound:
            return
        minute = at.replace(second=0, microsecond=0).isoformat()
        key = (minute, direction, str(peer), port, event.proto)
        bucket = self.buckets.get(key)
        if bucket is None:
            if len(self.buckets) >= self.max_keys:
                self.dropped += 1
                return
            bucket = self.buckets[key] = Bucket()
        self.kept += 1
        if event.kind == "NEW":
            bucket.connections += 1
        elif event.bytes is not None:
            bucket.bytes = (bucket.bytes or 0) + event.bytes

    def take(self) -> list[dict]:
        """Everything gathered, as the API's flow rows; the buffer starts over."""
        rows = [
            {
                "minute": minute,
                "direction": direction,
                "peer": peer,
                "port": port,
                "proto": proto,
                "connections": b.connections,
                "bytes": b.bytes,
            }
            for (minute, direction, peer, port, proto), b in self.buckets.items()
        ]
        self.buckets = {}
        return rows

    def put_back(self, rows: Iterable[dict]) -> None:
        """Rows a failed send didn't deliver, merged back in to go with the next one."""
        for r in rows:
            key = (r["minute"], r["direction"], r["peer"], r["port"], r["proto"])
            bucket = self.buckets.get(key)
            if bucket is None:
                if len(self.buckets) >= self.max_keys:
                    self.dropped += 1
                    continue
                bucket = self.buckets[key] = Bucket()
            bucket.connections += r["connections"]
            if r["bytes"] is not None:
                bucket.bytes = (bucket.bytes or 0) + r["bytes"]


# Interfaces whose addresses are container networks, not the NAS's own: Docker's default
# bridge and its per-network bridges (br-<12 hex>), and the usual Kubernetes CNIs.
CONTAINER_IFACE_PREFIXES = ("docker", "br-", "cni", "flannel", "cali", "kube", "veth")


def parse_ip_addr(data: list[dict], lan: list[Network]) -> Addresses:
    """``ip -json addr`` output: the NAS's addresses on real interfaces, and the networks
    on container bridges."""
    out = Addresses(lan=lan)
    for iface in data:
        name = iface.get("ifname", "")
        container = name.startswith(CONTAINER_IFACE_PREFIXES)
        for a in iface.get("addr_info", []):
            try:
                ip = ipaddress.ip_address(a["local"])
                net = ipaddress.ip_network(f"{a['local']}/{a['prefixlen']}", strict=False)
            except (KeyError, ValueError):
                continue
            if ip.is_loopback:
                continue
            if container:
                # Every bridge has an fe80:: address, and fe80::/64 is every link's: as a
                # container network it would swallow the LAN's link-local clients.
                if not ip.is_link_local and net not in out.containers:
                    out.containers.append(net)
            else:
                out.nas.add(ip)
    return out


def accounting(text: str | None) -> bool | None:
    """The contents of /proc/sys/net/netfilter/nf_conntrack_acct: on, off, or None if
    it couldn't be read."""
    if text is None:
        return None
    return text.strip() == "1"
