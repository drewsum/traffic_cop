"""The blocklist's pure parts: which networks can be entries, and the allowlist winning.

An entry has to be something a Cloudflare IP list takes (IPv4 /8 to /32, IPv6 /12 to /128)
and a public address, since nothing else ever reaches a tunnel. The allowlist always wins:
an entry inside an allowed network is left out, and one containing an allowed network is
split around it.
"""

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass, replace

Network = ipaddress.IPv4Network | ipaddress.IPv6Network

MIN_PREFIX = {4: 8, 6: 12}


def parse_network(value: str) -> Network:
    """An IP or CIDR, host bits dropped. Raises ValueError saying what's wrong."""
    try:
        return ipaddress.ip_network(value.strip(), strict=False)
    except ValueError as exc:
        raise ValueError(f"{value.strip()!r} is not an IP address or CIDR range") from exc


def blockable(value: str) -> Network:
    """A network that can go on the blocklist. Raises ValueError saying why not."""
    net = parse_network(value)
    if net.prefixlen < MIN_PREFIX[net.version]:
        raise ValueError(
            f"{net} is too wide: Cloudflare lists take IPv{net.version} ranges of "
            f"/{MIN_PREFIX[net.version]} or narrower"
        )
    if not net.is_global:
        raise ValueError(f"{net} is not a public address, so it never reaches a tunnel")
    return net


def label(net: Network) -> str:
    """A single address without its /32 or /128, a range as CIDR."""
    return str(net.network_address) if net.num_addresses == 1 else str(net)


@dataclass(frozen=True)
class Entry:
    network: Network
    source: str  # auto | manual
    reason: str


def subtract(entries: Iterable[Entry], allow: Iterable[Network]) -> list[Entry]:
    """The entries with every allowed network taken out, sorted by address."""
    allow = list(allow)
    out: list[Entry] = []
    for entry in entries:
        pieces = [entry.network]
        for a in allow:
            if a.version != entry.network.version:
                continue
            nxt: list[Network] = []
            for p in pieces:
                if p.subnet_of(a):  # type: ignore[arg-type]
                    continue
                if a.subnet_of(p):  # type: ignore[arg-type]
                    nxt.extend(p.address_exclude(a))  # type: ignore[arg-type]
                else:
                    nxt.append(p)
            pieces = nxt
        out.extend(replace(entry, network=p) for p in pieces)
    return sorted(out, key=lambda e: (e.network.version, e.network))


def overlaps(net: Network, allow: Iterable[Network]) -> bool:
    return any(a.version == net.version and a.overlaps(net) for a in allow)  # type: ignore[arg-type]
