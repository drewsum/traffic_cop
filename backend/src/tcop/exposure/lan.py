"""A gentle TCP connect scan of the NAS's own LAN address.

It catches what Docker can't report: the TrueNAS UI, SSH, SMB, NFS, apps on the host network.
A plain connect() needs no privileges; a few dozen at a time, with a short timeout, keeps it
light (a few hundred ports take seconds, once a day).
"""

import asyncio
import contextlib
from collections.abc import Awaitable, Callable

# Common service ports: remote access, file sharing, web UIs, databases, media, home lab.
DEFAULT_PORTS = sorted(
    {
        21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 389, 443, 445, 465, 515,
        548, 587, 631, 636, 873, 993, 995, 1080, 1194, 1433, 1883, 1900, 2049, 2375, 2376,
        3000, 3001, 3306, 3389, 3493, 4000, 4443, 5000, 5001, 5050, 5432, 5601, 5900, 5984,
        6379, 6443, 7000, 7443, 7878, 8000, 8001, 8008, 8080, 8081, 8082, 8083, 8086, 8088,
        8089, 8090, 8096, 8123, 8181, 8200, 8384, 8443, 8448, 8686, 8787, 8888, 8920, 8989,
        9000, 9001, 9090, 9091, 9100, 9117, 9200, 9443, 9696, 10000, 11211, 19999, 27017,
        32400, 51413,
    }
)  # fmt: skip

Connect = Callable[[str, int], Awaitable[object]]


def parse_ports(spec: str) -> list[int]:
    """``"22,80,8000-8010"`` -> sorted ports. Raises ValueError on nonsense."""
    ports: set[int] = set()
    for part in spec.replace(" ", "").split(","):
        if not part:
            continue
        lo, dash, hi = part.partition("-")
        if dash and not hi:
            raise ValueError(f"bad port range {part!r}")
        start, end = int(lo), int(hi or lo)
        if not 1 <= start <= end <= 65535:
            raise ValueError(f"bad port range {part!r}")
        ports.update(range(start, end + 1))
    return sorted(ports)


async def _open_connection(host: str, port: int) -> None:
    _, writer = await asyncio.open_connection(host, port)
    writer.close()
    with contextlib.suppress(OSError):
        await writer.wait_closed()


async def scan(
    host: str,
    ports: list[int],
    *,
    concurrency: int = 32,
    timeout: float = 1.5,
    connect: Connect = _open_connection,
) -> set[int]:
    """The ports in ``ports`` that accept a TCP connection on ``host``."""
    gate = asyncio.Semaphore(concurrency)

    async def probe(port: int) -> int | None:
        async with gate:
            try:
                await asyncio.wait_for(connect(host, port), timeout)
            except (OSError, TimeoutError):
                return None
            return port

    found = await asyncio.gather(*(probe(p) for p in ports))
    return {p for p in found if p is not None}
