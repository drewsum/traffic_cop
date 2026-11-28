"""Containers on the NAS, read through a docker-socket-proxy that allows only listing them.

Each ingress service (``http://host:port``) is matched to the container behind it: by
container name, compose service name or IP on a Docker network when the service names one,
otherwise (the service points at the NAS itself) by the host port the container publishes.
"""

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

# Addresses that mean "this machine" from inside a container.
LOCAL_HOSTS = frozenset(
    {"localhost", "127.0.0.1", "::1", "host.docker.internal", "host.containers.internal"}
)
DEFAULT_PORTS = {"http": 80, "https": 443, "ssh": 22, "rdp": 3389, "smb": 445}


class DockerError(RuntimeError):
    pass


@dataclass(frozen=True)
class PublishedPort:
    port: int  # on the host
    private: int  # in the container
    proto: str  # tcp | udp


@dataclass(frozen=True)
class Container:
    id: str
    name: str
    image: str
    state: str  # running | exited | ...
    status: str  # "Up 3 days", "Exited (0) 2 hours ago"
    ports: tuple[PublishedPort, ...]
    names: frozenset[str]  # its name, compose service and DNS names: how others reach it
    ips: frozenset[str]
    networks: frozenset[str] = frozenset()  # the Docker networks it's on

    @property
    def running(self) -> bool:
        return self.state == "running"


def parse_containers(rows: list[dict]) -> list[Container]:
    out = []
    for r in rows:
        name = ((r.get("Names") or ["/" + r.get("Id", "")[:12]])[0]).lstrip("/")
        names = {name}
        service = (r.get("Labels") or {}).get("com.docker.compose.service")
        if service:
            names.add(service)
        ips = set()
        networks = (r.get("NetworkSettings") or {}).get("Networks") or {}
        for net in networks.values():
            names.update(net.get("Aliases") or [])
            names.update(net.get("DNSNames") or [])
            if net.get("IPAddress"):
                ips.add(net["IPAddress"])
        # Published on IPv4 and IPv6 both: one entry each, the same port.
        ports = sorted(
            {
                PublishedPort(p["PublicPort"], p["PrivatePort"], p.get("Type", "tcp"))
                for p in r.get("Ports") or []
                if p.get("PublicPort")
            },
            key=lambda p: (p.port, p.proto),
        )
        out.append(
            Container(
                id=r.get("Id", ""),
                name=name,
                image=r.get("Image", ""),
                state=r.get("State", ""),
                status=r.get("Status", ""),
                ports=tuple(ports),
                names=frozenset(n.lower() for n in names),
                ips=frozenset(ips),
                networks=frozenset(networks),
            )
        )
    return out


async def fetch_containers(url: str, client: httpx.AsyncClient | None = None) -> list[Container]:
    own = client is None
    client = client or httpx.AsyncClient(timeout=10.0)
    try:
        res = await client.get(f"{url.rstrip('/')}/containers/json", params={"all": "1"})
        res.raise_for_status()
        return parse_containers(res.json())
    except (httpx.HTTPError, ValueError) as exc:
        raise DockerError(f"can't list containers at {url}: {exc}") from exc
    finally:
        if own:
            await client.aclose()


def parse_service(service: str | None) -> tuple[str, int] | None:
    """``http://host:port`` -> (host, port). None for services that aren't a network address
    (``http_status:404``, ``unix:/path``, ``hello_world``)."""
    if not service or "://" not in service:
        return None
    parts = urlsplit(service)
    if not parts.hostname:
        return None
    try:
        port = parts.port or DEFAULT_PORTS.get(parts.scheme)
    except ValueError:
        return None
    return (parts.hostname.lower(), port) if port else None


def is_nas(host: str, nas_host: str | None) -> bool:
    """Whether a service host is the NAS itself. With TCOP_NAS_HOST unset, any IP address is
    assumed to be (a name could be a container, or another machine)."""
    if host in LOCAL_HOSTS:
        return True
    if nas_host:
        return host == nas_host.lower()
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


@dataclass(frozen=True)
class Match:
    container: Container
    port: int  # the container's own port


def match_service(service: str | None, containers: list[Container], nas_host: str | None):
    target = parse_service(service)
    if target is None:
        return None
    host, port = target
    for c in containers:
        if host in c.names or host in c.ips:
            return Match(c, port)
    if not is_nas(host, nas_host):
        return None
    published = [(c, p) for c in containers for p in c.ports if p.port == port and p.proto == "tcp"]
    published.sort(key=lambda cp: not cp[0].running)
    return Match(published[0][0], published[0][1].private) if published else None
