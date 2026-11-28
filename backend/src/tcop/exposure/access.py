"""Cloudflare Access: which tunnel hostnames ask for a login before reaching the service, and
which public ones serve an admin UI.

An Access application covers one or more destinations (``host``, ``*.host``, ``host/path``)
and has policies. Bypass (or Service Auth) for everyone makes it public again; Allow for
everyone admits anyone who can complete a login, which with one-time PINs is any email
address. Hostnames no application covers are public.

Reading applications needs the token's *Access: Apps and Policies Read* permission.
"""

import logging
import re
from dataclasses import dataclass

from tcop.cloudflare import Cloudflare, CloudflareError
from tcop.exposure.cloudflare import host_matches, normalize
from tcop.exposure.docker import is_nas, parse_service

log = logging.getLogger(__name__)

# What a hostname's Access protection is, weakest first.
PUBLIC = "public"  # no Access application covers it
BYPASS = "bypass"  # covered, but a Bypass / Service Auth policy lets everyone through
PARTIAL = "partial"  # only some paths are covered
EVERYONE = "everyone"  # an Allow policy for everyone: any login (any email, with a PIN)
LOGIN = "login"  # only the people the policies name
# Where an admin UI should not be: reachable by anyone on the internet.
OPEN = frozenset({PUBLIC, BYPASS, PARTIAL})


@dataclass(frozen=True)
class AccessApp:
    name: str
    destinations: tuple[tuple[str, str], ...]  # (host or *.host, path or "")
    protection: str  # LOGIN, EVERYONE or BYPASS


def _destination(uri: str) -> tuple[str, str]:
    uri = re.sub(r"^[a-z]+://", "", uri.strip().lower())
    host, _, path = uri.partition("/")
    path = ("/" + path).rstrip("/*") if path else ""
    return normalize(host), path


def _everyone(policy: dict) -> bool:
    return any("everyone" in rule for rule in policy.get("include") or [])


def protection(policies: list[dict]) -> str:
    """An application's effective protection, from its policies. No policies: Access lets
    nobody in, which is protected too."""
    if any(p.get("decision") in ("bypass", "non_identity") and _everyone(p) for p in policies):
        return BYPASS
    if any(
        p.get("decision") == "allow" and _everyone(p) and not p.get("require") for p in policies
    ):
        return EVERYONE
    return LOGIN


def parse_apps(rows: list[dict]) -> list[AccessApp]:
    apps = []
    for r in rows:
        uris = [d.get("uri", "") for d in r.get("destinations") or [] if d.get("type") == "public"]
        uris = uris or list(r.get("self_hosted_domains") or []) or [r.get("domain") or ""]
        destinations = tuple(_destination(u) for u in uris if u)
        if destinations:
            apps.append(
                AccessApp(r.get("name") or destinations[0][0], destinations,
                          protection(r.get("policies") or []))
            )  # fmt: skip
    return apps


def _covers(path: str, rule_path: str) -> bool:
    return not path or rule_path == path or rule_path.startswith(path + "/")


def classify(hostname: str, path: str, apps: list[AccessApp]) -> tuple[str, str | None]:
    """(protection, the application's name) for one hostname rule. An exact host beats a
    wildcard, as at Cloudflare."""
    full: list[tuple[bool, AccessApp]] = []
    partial: list[AccessApp] = []
    for app in apps:
        for host, app_path in app.destinations:
            if not host_matches(host, hostname):
                continue
            if _covers(app_path, path):
                full.append((host == hostname, app))
            else:
                partial.append(app)
    if full:
        full.sort(key=lambda m: not m[0])
        app = full[0][1]
        return app.protection, app.name
    if partial:
        return PARTIAL, partial[0].name
    return PUBLIC, None


async def fetch_apps(cf: Cloudflare, account_id: str) -> list[AccessApp] | None:
    """Every Access application, or None when they can't be read (most likely the token
    lacks Access read)."""
    try:
        rows = await cf.rest(f"/accounts/{account_id}/access/apps")
    except CloudflareError as exc:
        log.info("can't read Access applications: %s", exc)
        return None
    return parse_apps(rows)


# --- admin UIs ---------------------------------------------------------------------------

# Image, container or hostname fragments of software whose web UI administers something: a
# login page for the NAS, the containers, the network or the downloads. Exposed without
# Access, that login page is all that stands between the internet and it.
ADMIN_UIS: tuple[tuple[str, str], ...] = (
    ("portainer", "Portainer"), ("truenas", "TrueNAS"), ("freenas", "TrueNAS"),
    ("proxmox", "Proxmox"), ("pihole", "Pi-hole"), ("pi-hole", "Pi-hole"),
    ("adguard", "AdGuard Home"), ("homeassistant", "Home Assistant"),
    ("home-assistant", "Home Assistant"), ("grafana", "Grafana"), ("prometheus", "Prometheus"),
    ("unifi", "UniFi"), ("nginx-proxy-manager", "Nginx Proxy Manager"),
    ("traefik", "Traefik"), ("cockpit", "Cockpit"), ("webmin", "Webmin"),
    ("phpmyadmin", "phpMyAdmin"), ("pgadmin", "pgAdmin"), ("adminer", "Adminer"),
    ("syncthing", "Syncthing"), ("dozzle", "Dozzle"), ("uptime-kuma", "Uptime Kuma"),
    ("dockge", "Dockge"), ("yacht", "Yacht"), ("cadvisor", "cAdvisor"), ("netdata", "Netdata"),
    ("glances", "Glances"), ("kibana", "Kibana"), ("code-server", "code-server"),
    ("jupyter", "Jupyter"), ("filebrowser", "File Browser"), ("duplicati", "Duplicati"),
    ("sonarr", "Sonarr"), ("radarr", "Radarr"), ("lidarr", "Lidarr"), ("readarr", "Readarr"),
    ("prowlarr", "Prowlarr"), ("bazarr", "Bazarr"), ("jackett", "Jackett"),
    ("qbittorrent", "qBittorrent"), ("transmission", "Transmission"), ("deluge", "Deluge"),
    ("sabnzbd", "SABnzbd"), ("nzbget", "NZBGet"), ("opnsense", "OPNsense"),
    ("pfsense", "pfSense"), ("openwrt", "OpenWrt"), ("minio", "MinIO"),
)  # fmt: skip
# Well-known admin ports, for services with no container to name them.
ADMIN_PORTS = {9000: "Portainer", 9443: "Portainer", 8006: "Proxmox", 81: "Nginx Proxy Manager",
               10000: "Webmin"}  # fmt: skip


def _image_name(image: str | None) -> str:
    """``ghcr.io/org/name:tag@sha`` -> ``name``."""
    if not image:
        return ""
    return image.split("@")[0].rsplit("/", 1)[-1].split(":")[0].lower()


def admin_ui(
    hostname: str,
    service: str | None,
    container_name: str | None,
    container_image: str | None,
    nas_host: str | None,
) -> str | None:
    """The admin UI a hostname serves, or None when it doesn't look like one. A known
    container decides by its image and name; without one, the hostname and port do."""
    if container_name or container_image:
        for text in (_image_name(container_image), (container_name or "").lower()):
            for key, label in ADMIN_UIS:
                if key in text:
                    return label
        return None
    labels = re.split(r"[.\-_]", hostname.lower())
    first = hostname.lower().split(".")[0]
    for key, label in ADMIN_UIS:
        if key in labels or key == first:
            return label
    if "admin" in labels:
        return "an admin page"
    target = parse_service(service)
    if target:
        host, port = target
        if port in ADMIN_PORTS:
            return ADMIN_PORTS[port]
        if port in (80, 443) and is_nas(host, nas_host):
            return "the NAS's web UI"
    return None
