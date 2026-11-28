"""What the internet sees on the WAN IP.

Everything is meant to come in through Cloudflare Tunnels, which dial out, so no port should
be open on the WAN address at all. Shodan InternetDB (free, no key) reports the ports and
known CVEs its scanners have seen on an IP; it refreshes roughly weekly, so a port can take a
few days to appear or disappear there.
"""

from dataclasses import dataclass, field

import httpx

TRACE_URL = "https://1.1.1.1/cdn-cgi/trace"
INTERNETDB_URL = "https://internetdb.shodan.io/{ip}"


class WanError(RuntimeError):
    pass


@dataclass
class WanReport:
    ip: str
    ports: list[int] = field(default_factory=list)
    vulns: list[str] = field(default_factory=list)
    cpes: list[str] = field(default_factory=list)
    hostnames: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)


def parse_trace(text: str) -> str | None:
    for line in text.splitlines():
        key, _, value = line.partition("=")
        if key == "ip" and value:
            return value.strip()
    return None


async def check(client: httpx.AsyncClient) -> WanReport:
    try:
        trace = await client.get(TRACE_URL)
        trace.raise_for_status()
        ip = parse_trace(trace.text)
        if not ip:
            raise WanError("Cloudflare's trace didn't include an IP")
        res = await client.get(INTERNETDB_URL.format(ip=ip))
        if res.status_code == 404:  # nothing seen on this IP: no open ports
            return WanReport(ip)
        res.raise_for_status()
        body = res.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise WanError(f"WAN check failed: {exc}") from exc
    return WanReport(
        ip=ip,
        ports=sorted(int(p) for p in body.get("ports") or []),
        vulns=sorted(body.get("vulns") or []),
        cpes=body.get("cpes") or [],
        hostnames=body.get("hostnames") or [],
        tags=body.get("tags") or [],
    )
