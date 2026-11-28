"""cloudflared's own view of its tunnel: connections to Cloudflare's edge, requests, errors
reaching the origin, and round-trip time, from each connector's Prometheus metrics.

The Cloudflare API says whether a tunnel is up; a connector's metrics say how well it's doing,
and notice a dead connector within a minute or two. cloudflared serves them on its
``--metrics`` address (``--metrics 0.0.0.0:2000`` in a container, with the port published).
"""

import re
from dataclasses import dataclass, field

import httpx

# name{labels} value [timestamp]
_SAMPLE = re.compile(r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{(.*)\})?\s+(\S+)")
_LABEL = re.compile(r'(\w+)="((?:[^"\\]|\\.)*)"')

Samples = dict[str, list[tuple[dict[str, str], float]]]


class MetricsError(RuntimeError):
    pass


def parse_prometheus(text: str) -> Samples:
    out: Samples = {}
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        m = _SAMPLE.match(line)
        if not m:
            continue
        try:
            value = float(m.group(3))
        except ValueError:
            continue
        labels = dict(_LABEL.findall(m.group(2) or ""))
        out.setdefault(m.group(1), []).append((labels, value))
    return out


@dataclass
class Snapshot:
    name: str
    url: str
    ok: bool = False
    error: str | None = None
    connections: int = 0  # live connections to Cloudflare's edge (normally 4)
    requests: float | None = None  # counters since cloudflared started
    errors: float | None = None
    concurrent: int = 0
    rtt_ms: float | None = None  # mean smoothed RTT to the edge
    version: str | None = None
    locations: list[str] = field(default_factory=list)  # edge data centers, e.g. ord07

    @property
    def up(self) -> bool:
        return self.ok and self.connections > 0


def _total(samples: Samples, name: str) -> float | None:
    rows = samples.get(name)
    return sum(v for _, v in rows) if rows else None


def snapshot(name: str, url: str, samples: Samples) -> Snapshot:
    if "cloudflared_tunnel_ha_connections" not in samples:
        raise MetricsError("not cloudflared's metrics (no cloudflared_tunnel_ha_connections)")
    rtts = [v for _, v in samples.get("quic_client_smoothed_rtt", []) if v > 0]
    build = samples.get("build_info") or samples.get("cloudflared_build_info") or []
    locations = sorted(
        {lb["edge_location"] for lb, _ in samples.get("cloudflared_tunnel_server_locations", [])
         if lb.get("edge_location")}
    )  # fmt: skip
    return Snapshot(
        name=name,
        url=url,
        ok=True,
        connections=int(_total(samples, "cloudflared_tunnel_ha_connections") or 0),
        requests=_total(samples, "cloudflared_tunnel_total_requests"),
        errors=_total(samples, "cloudflared_tunnel_request_errors"),
        concurrent=int(_total(samples, "cloudflared_tunnel_concurrent_requests_per_tunnel") or 0),
        rtt_ms=round(sum(rtts) / len(rtts), 1) if rtts else None,
        version=build[0][0].get("version") if build else None,
        locations=locations,
    )


def parse_targets(spec: str) -> list[tuple[str, str]]:
    """``media=http://nas:2000/metrics, http://nas:2001/metrics`` -> [(name, url)]. An unnamed
    URL is named after its host and port."""
    out = []
    for part in (p.strip() for p in spec.split(",")):
        if not part:
            continue
        name, sep, url = part.partition("=")
        if not sep or "://" in name:
            name, url = "", part
        url = url.strip()
        if not url.startswith(("http://", "https://")):
            raise ValueError(f"{part!r}: expected [name=]http://host:port/metrics")
        if not re.search(r"://[^/]+/", url):
            url = url.rstrip("/") + "/metrics"
        out.append((name.strip() or re.sub(r"^https?://([^/]+).*$", r"\1", url), url))
    return out


async def scrape(client: httpx.AsyncClient, name: str, url: str) -> Snapshot:
    try:
        res = await client.get(url)
        res.raise_for_status()
        return snapshot(name, url, parse_prometheus(res.text))
    except httpx.HTTPStatusError as exc:
        error = f"HTTP {exc.response.status_code}"
    except httpx.HTTPError as exc:
        error = f"unreachable ({type(exc).__name__})"
    except MetricsError as exc:
        error = str(exc)
    return Snapshot(name=name, url=url, error=error)
