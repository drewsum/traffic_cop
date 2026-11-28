"""The exposure jobs against a real database (respx stands in for Cloudflare, the socket proxy
and InternetDB)."""

import asyncio
import copy
import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
import respx
from cf_helpers import fixture
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from tcop import state
from tcop.api.app import create_app
from tcop.cli import main
from tcop.cloudflare import API
from tcop.config import get_settings
from tcop.db import get_sessionmaker
from tcop.db.models import ExposureEvent, HealthCheck, Hostname, LanPort, Tunnel
from tcop.exposure import jobs, wan

pytestmark = pytest.mark.db

FIXTURES = Path(__file__).parent / "fixtures"
ACCOUNT = "acc"
DOCKER = "http://docker-proxy:2375"
NAS = "192.168.1.10"
NOW = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)


def tid(n):
    return f"00000000-0000-4000-8000-{n:012d}"


@pytest.fixture
def db(db_env, monkeypatch):
    main(["migrate"])
    with get_sessionmaker()() as s, s.begin():
        s.execute(
            text(
                "TRUNCATE tunnels, hostnames, lan_ports, wan_ports, exposure_events, app_state, "
                "health, requests"
            )
        )
    for name, value in {
        "TCOP_CF_API_TOKEN": "t",
        "TCOP_CF_ACCOUNT_ID": ACCOUNT,
        "TCOP_DOCKER_URL": DOCKER,
        "TCOP_NAS_HOST": NAS,
    }.items():
        monkeypatch.setenv(name, value)
    get_settings.cache_clear()
    return get_settings()


class World:
    """What Cloudflare and Docker answer; tests change it between runs."""

    def __init__(self):
        self.tunnels = fixture("tunnels.json")
        self.configs = fixture("tunnel_configurations.json")
        self.dns = fixture("dns_records.json")
        self.containers = json.loads((FIXTURES / "docker" / "containers.json").read_text())
        self.access = fixture("access_apps.json")

    def mock(self):
        respx.get(f"{API}/zones").respond(json=fixture("zones.json"))
        respx.get(f"{API}/accounts/{ACCOUNT}/cfd_tunnel").mock(
            side_effect=lambda _: respx.MockResponse(json=self.tunnels)
        )
        respx.get(url__regex=r".*/cfd_tunnel/(?P<t>[^/]+)/configurations").mock(
            side_effect=lambda _, t: respx.MockResponse(json=self.configs[t])
        )
        respx.get(url__regex=r".*/zones/[^/]+/dns_records").mock(
            side_effect=lambda _: respx.MockResponse(json=self.dns)
        )
        respx.get(f"{DOCKER}/containers/json").mock(
            side_effect=lambda _: respx.MockResponse(json=self.containers)
        )
        respx.get(f"{API}/accounts/{ACCOUNT}/access/apps").mock(
            side_effect=lambda _: respx.MockResponse(json=self.access)
        )

    def tunnel(self, n):
        return next(t for t in self.tunnels["result"] if t["id"] == tid(n))


def run(job, *args, **kwargs):
    asyncio.run(job(get_settings(), *args, **kwargs))


def events() -> list[tuple[str, str, str]]:
    with get_sessionmaker()() as s:
        rows = s.scalars(select(ExposureEvent).order_by(ExposureEvent.id))
        return [(e.kind, e.severity, e.subject) for e in rows]


def check(name):
    with get_sessionmaker()() as s:
        return s.get(HealthCheck, name)


@respx.mock
def test_the_first_inventory_is_a_baseline_and_later_changes_are_events(db):
    world = World()
    world.mock()
    run(jobs.run_inventory, NOW)

    with get_sessionmaker()() as s:
        hosts = {h.hostname: h for h in s.scalars(select(Hostname))}
        assert s.query(Tunnel).count() == 5
        ports = {(p.port, p.proto): p for p in s.scalars(select(LanPort))}
    assert set(hosts) == {
        "camaro.example.com",
        "family-media.example.com",
        "photos.example.com",
        "photohome.example.com",
        "sat.example.com",
        "old.example.com",
    }
    assert hosts["photos.example.com"].container_name == "ix-immich-server-1"
    assert hosts["photos.example.com"].in_dns and hosts["photos.example.com"].in_ingress
    assert hosts["sat.example.com"].container_name is None  # its container is stopped
    old = hosts["old.example.com"]
    assert old.in_dns and not old.in_ingress and old.service is None
    assert set(ports) == {
        (32770, "tcp"), (32771, "tcp"), (8092, "tcp"), (40080, "tcp"), (32400, "tcp"),
        (1900, "udp"),
    }  # fmt: skip
    # Only the problem is an event on the first run: stale DNS from a deleted tunnel.
    assert events() == [("dns_stale", "warning", "old.example.com")]
    assert check("tunnels").status == "ok" and check("docker").status == "ok"

    # The same answers again: nothing new.
    run(jobs.run_inventory, NOW + timedelta(minutes=15))
    assert len(events()) == 1


@respx.mock
def test_changes_after_the_baseline_are_recorded(db):
    world = World()
    world.mock()
    run(jobs.run_inventory, NOW)
    first = len(events())

    world.tunnel(2)["status"] = "down"
    world.tunnel(2)["connections"] = []
    photos = world.configs[tid(4)]["result"]["config"]["ingress"][0]
    photos["service"] = "http://192.168.1.10:32772"
    # satdump's tunnel is deleted, but its DNS record stays.
    world.tunnels["result"] = [t for t in world.tunnels["result"] if t["id"] != tid(6)]
    # A new tunnel whose hostname has no DNS record yet.
    new = copy.deepcopy(world.tunnel(5))
    new.update(id=tid(7), name="new-tunnel")
    world.tunnels["result"].append(new)
    world.configs[tid(7)] = copy.deepcopy(world.configs[tid(5)])
    world.configs[tid(7)]["result"]["config"]["ingress"][0]["hostname"] = "new.example.com"
    # Plex stops: its published ports close.
    world.containers = [c for c in world.containers if c["Names"] != ["/ix-plex-1"]]

    run(jobs.run_inventory, NOW + timedelta(minutes=15))
    assert sorted(events()[first:]) == sorted(
        [
            ("tunnel_down", "warning", "camaro-web"),
            ("service_changed", "warning", "photos.example.com"),
            ("tunnel_removed", "info", "satdump-tunnel"),
            ("hostname_removed", "info", "sat.example.com"),
            ("dns_stale", "warning", "sat.example.com"),
            ("tunnel_added", "info", "new-tunnel"),
            ("hostname_added", "warning", "new.example.com"),
            ("dns_missing", "info", "new.example.com"),
            ("lan_port_closed", "info", "32400/tcp"),
            ("lan_port_closed", "info", "1900/udp"),
        ]
    )
    health = check("tunnels")
    assert health.status == "warning" and "camaro-web" in health.message

    # Back up again.
    world.tunnel(2)["status"] = "healthy"
    run(jobs.run_inventory, NOW + timedelta(minutes=30))
    assert events()[-1] == ("tunnel_up", "info", "camaro-web")
    assert check("tunnels").status == "ok"


@respx.mock
def test_dns_and_docker_failures_leave_what_was_known(db):
    world = World()
    world.mock()
    run(jobs.run_inventory, NOW)
    respx.get(url__regex=r".*/zones/[^/]+/dns_records").respond(
        403, json={"success": False, "errors": [{"code": 10000, "message": "Authentication error"}]}
    )
    respx.get(f"{DOCKER}/containers/json").respond(500)
    run(jobs.run_inventory, NOW + timedelta(minutes=15))

    with get_sessionmaker()() as s:
        hosts = {h.hostname: h for h in s.scalars(select(Hostname).where(Hostname.active))}
    assert hosts["old.example.com"].in_dns  # still known as stale
    assert hosts["photos.example.com"].in_dns
    assert hosts["photos.example.com"].container_name == "ix-immich-server-1"
    assert len(events()) == 1
    assert "DNS" in check("tunnels").message and check("tunnels").status == "warning"
    assert check("docker").status == "error"


def test_jobs_say_what_to_set_when_unconfigured(db, monkeypatch):
    for name in ("TCOP_CF_API_TOKEN", "TCOP_DOCKER_URL", "TCOP_NAS_HOST"):
        monkeypatch.delenv(name)
    monkeypatch.setenv("TCOP_WAN_CHECK", "false")
    get_settings.cache_clear()
    run(jobs.run_inventory)
    run(jobs.run_wan)
    run(jobs.run_lan_scan)
    for name in ("tunnels", "docker", "wan", "lan_scan"):
        assert check(name).status == "disabled", name


def fake_connect(open_ports, tried=None):
    async def connect(host, port):
        assert host == NAS
        if tried is not None:
            tried.add(port)
        if port not in open_ports:
            raise ConnectionRefusedError

    return connect


@respx.mock
def test_the_lan_scan_records_ports_outside_docker(db, monkeypatch):
    World().mock()
    run(jobs.run_inventory, NOW)
    first = len(events())

    run(jobs.run_lan_scan, NOW, connect=fake_connect({22, 443, 32770}))
    with get_sessionmaker()() as s:
        ports = {p.port: p for p in s.scalars(select(LanPort).where(LanPort.proto == "tcp"))}
    assert ports[22].open and ports[22].via_scan and not ports[22].via_docker
    assert ports[32770].via_scan and ports[32770].via_docker
    assert len(events()) == first  # the first scan is a baseline

    # Published container ports and ports a tunnel forwards to are always scanned, even
    # outside TCOP_LAN_SCAN_PORTS.
    monkeypatch.setenv("TCOP_LAN_SCAN_PORTS", "22,443,445")
    get_settings.cache_clear()
    tried = set()
    run(jobs.run_lan_scan, NOW + timedelta(days=1), connect=fake_connect({22, 445}, tried))
    # 40081: the stopped satdump container's tunneled port, which Docker doesn't list.
    assert {22, 443, 445, 32400, 32770, 8092, 40081} <= tried and 1900 not in tried
    assert sorted(events()[first:]) == [
        ("lan_port_closed", "info", "443/tcp"),
        ("lan_port_opened", "warning", "445/tcp"),
    ]
    with get_sessionmaker()() as s:
        immich = s.scalars(select(LanPort).where(LanPort.port == 32770)).one()
    assert immich.open and immich.via_docker and not immich.via_scan
    assert "2 of" in check("lan_scan").message

    monkeypatch.setenv("TCOP_LAN_SCAN_PORTS", "22-")
    get_settings.cache_clear()
    run(jobs.run_lan_scan, NOW, connect=fake_connect(set()))
    assert check("lan_scan").status == "error"


@respx.mock
def test_any_wan_port_is_an_event_and_one_open_on_the_nas_is_critical(db):
    World().mock()
    run(jobs.run_inventory, NOW)  # Plex publishes 32400 on the NAS
    first = len(events())
    respx.get(wan.TRACE_URL).respond(text=(FIXTURES / "wan" / "trace.txt").read_text())
    shodan = respx.get(re.compile(r"https://internetdb\.shodan\.io/.*")).respond(
        json=json.loads((FIXTURES / "wan" / "internetdb.json").read_text())
    )

    run(jobs.run_wan, NOW)
    assert sorted(events()[first:]) == [
        ("wan_port_opened", "critical", "32400"),
        ("wan_port_opened", "warning", "8443"),
    ]
    assert check("wan").status == "warning" and "32400" in check("wan").message

    run(jobs.run_wan, NOW + timedelta(hours=6))
    assert len(events()) == first + 2  # still open: no new events

    shodan.respond(404, json={"detail": "No information available"})
    run(jobs.run_wan, NOW + timedelta(hours=12))
    assert [e[0] for e in events()[first + 2 :]] == ["wan_port_closed"] * 2
    assert check("wan").status == "ok"


@respx.mock
def test_the_exposure_api(db):
    World().mock()
    run(jobs.run_inventory, NOW)
    respx.get(wan.TRACE_URL).respond(text=(FIXTURES / "wan" / "trace.txt").read_text())
    respx.get(re.compile(r"https://internetdb\.shodan\.io/.*")).respond(
        json=json.loads((FIXTURES / "wan" / "internetdb.json").read_text())
    )
    run(jobs.run_wan, NOW)
    with get_sessionmaker()() as s, s.begin():
        s.execute(
            text(
                "INSERT INTO requests (zone_id, minute, ip, host, path, method, status, ua, "
                "count, bytes_out, bytes_in, sample_interval, key) VALUES "
                "('z', now() - interval '1 hour', '203.0.113.1', 'photos.example.com', '/', "
                "'GET', 200, '', 7, 0, 0, 1, gen_random_uuid()), "
                "('z', now() - interval '3 days', '203.0.113.1', 'photos.example.com', '/', "
                "'GET', 200, '', 5, 0, 0, 1, gen_random_uuid())"
            )
        )

    body = TestClient(create_app()).get("/api/exposure").json()
    assert len(body["tunnels"]) == 5
    hosts = {h["hostname"]: h for h in body["hostnames"]}
    photos = hosts["photos.example.com"]
    assert photos["tunnel"] == "immich-tunnel" and photos["container_name"] == "ix-immich-server-1"
    assert photos["requests_24h"] == 7 and photos["last_request"] is not None
    assert hosts["old.example.com"]["in_ingress"] is False
    assert hosts["camaro.example.com"]["requests_24h"] == 0
    ports = {(p["port"], p["proto"]): p for p in body["lan_ports"]}
    assert ports[(32770, "tcp")]["tunneled_by"] == ["photos.example.com"]
    assert ports[(32400, "tcp")]["tunneled_by"] == []  # LAN only
    assert body["wan"]["ip"] == "203.0.113.7" and body["wan"]["open_ports"] == [8443, 32400]
    assert body["events"][0]["kind"] == "wan_port_opened"


def add_rule(world, n, hostname, service):
    world.configs[tid(n)]["result"]["config"]["ingress"].insert(
        0, {"hostname": hostname, "service": service}
    )


@respx.mock
def test_access_protection_and_admin_uis_open_to_the_internet(db):
    world = World()
    add_rule(world, 2, "docker.example.com", f"http://{NAS}:9443")  # Portainer, no container
    world.mock()
    run(jobs.run_inventory, NOW)

    with get_sessionmaker()() as s:
        hosts = {h.hostname: h for h in s.scalars(select(Hostname).where(Hostname.in_ingress))}
    assert (hosts["photos.example.com"].access, hosts["photos.example.com"].access_app) == (
        "login",
        "Photos",
    )
    assert hosts["family-media.example.com"].access == "partial"  # only /admin
    assert hosts["camaro.example.com"].access == "public"
    assert hosts["docker.example.com"].admin_ui == "Portainer"
    # A problem, so an event even on the first run.
    assert ("admin_exposed", "warning", "docker.example.com") in events()
    assert check("access").status == "warning" and "docker.example.com" in check("access").message

    # Put it behind Access: no new admin event, the check clears.
    world.access["result"].append(
        {"name": "Portainer", "domain": "docker.example.com",
         "policies": [{"decision": "allow", "include": [{"email": {"email": "me@example.com"}}]}]}
    )  # fmt: skip
    before = len(events())
    run(jobs.run_inventory, NOW + timedelta(minutes=15))
    assert events()[before:] == [("access_added", "info", "docker.example.com")]
    assert check("access").status == "ok"

    # Photos loses its application; Portainer's turns into a bypass: back to an alert.
    world.access["result"] = [
        {"name": "Portainer", "domain": "docker.example.com",
         "policies": [{"decision": "bypass", "include": [{"everyone": {}}]}]}
    ]  # fmt: skip
    before = len(events())
    run(jobs.run_inventory, NOW + timedelta(minutes=30))
    assert sorted(events()[before:]) == [
        ("access_removed", "warning", "photos.example.com"),
        ("admin_exposed", "warning", "docker.example.com"),
    ]

    # A token without Access read: what was known stays, the check says what's missing.
    respx.get(f"{API}/accounts/{ACCOUNT}/access/apps").respond(
        403, json={"success": False, "errors": [{"code": 10000, "message": "Authentication error"}]}
    )
    before = len(events())
    run(jobs.run_inventory, NOW + timedelta(minutes=45))
    assert events()[before:] == []
    assert check("access").status == "disabled"
    with get_sessionmaker()() as s:
        photos = s.scalar(select(Hostname).where(Hostname.hostname == "photos.example.com"))
        assert photos.access == "public"


METRICS = (FIXTURES / "cloudflared" / "metrics.txt").read_text()


def connectors():
    with get_sessionmaker()() as s:
        return {c["name"]: c for c in state.get(s, jobs.CLOUDFLARED_STATE)["connectors"]}


@respx.mock
def test_cloudflared_connectors_rates_and_alerts(db, monkeypatch):
    monkeypatch.setenv("TCOP_CLOUDFLARED_METRICS", "media=http://nas.test:2000/metrics")
    get_settings.cache_clear()
    route = respx.get("http://nas.test:2000/metrics")
    route.respond(text=METRICS)
    run(jobs.run_cloudflared, NOW)
    media = connectors()["media"]
    assert media["up"] and media["connections"] == 4 and media["req_per_min"] is None
    assert check("cloudflared").status == "ok"

    # A minute later: 600 more requests, 30 more errors: rates, and an error warning.
    later = METRICS.replace("total_requests 9132", "total_requests 9732").replace(
        "request_errors 12", "request_errors 42"
    )
    route.respond(text=later)
    run(jobs.run_cloudflared, NOW + timedelta(minutes=1))
    media = connectors()["media"]
    assert (media["req_per_min"], media["err_per_min"]) == (600, 30)
    assert check("cloudflared").status == "warning"

    # Down: one miss is a blip, the second is an event; back up is another.
    route.side_effect = httpx.ConnectError("refused")
    run(jobs.run_cloudflared, NOW + timedelta(minutes=2))
    assert events() == [] and check("cloudflared").status == "error"
    run(jobs.run_cloudflared, NOW + timedelta(minutes=3))
    assert events() == [("connector_down", "warning", "media")]
    assert "unreachable" in check("cloudflared").message
    route.side_effect = None
    route.respond(text=later.replace("ha_connections 4", "ha_connections 0"))
    run(jobs.run_cloudflared, NOW + timedelta(minutes=4))
    assert len(events()) == 1  # connected to nothing: still down
    route.respond(text=later)
    run(jobs.run_cloudflared, NOW + timedelta(minutes=5))
    assert events()[-1] == ("connector_up", "info", "media")
    assert check("cloudflared").status == "ok"


@respx.mock
def test_cloudflared_found_through_docker(db):
    respx.get(f"{DOCKER}/containers/json").respond(json=[])
    run(jobs.run_cloudflared, NOW)
    assert check("cloudflared").status == "disabled"
    with get_sessionmaker()() as s, s.begin():
        for port, name, image in (
            (2000, "ix-cloudflared-photos-1", "cloudflare/cloudflared:2026.11.0"),
            (8080, "web", "nginx"),
        ):
            s.add(
                LanPort(port=port, proto="tcp", via_docker=True, via_scan=False, open=True,
                        container_name=name, container_image=image, first_seen=NOW,
                        last_seen=NOW)
            )  # fmt: skip
    respx.get(f"http://{NAS}:2000/metrics").respond(text=METRICS)
    run(jobs.run_cloudflared, NOW)
    assert list(connectors()) == ["ix-cloudflared-photos-1"]
    assert check("cloudflared").status == "ok"


def _cloudflared_container(
    name, networks, state="running", image="cloudflare/cloudflared:2026.11.0"
):
    return {
        "Id": name, "Names": [f"/{name}"], "Image": image, "State": state, "Status": "",
        "Ports": [], "NetworkSettings": {"Networks": {n: {} for n in networks}},
    }  # fmt: skip


@respx.mock
def test_cloudflared_found_on_the_shared_network(db):
    respx.get(f"{DOCKER}/containers/json").respond(
        json=[
            _cloudflared_container("ix-cf-media-1", ["ix-cf-media_default", "tcop_cloudflared"]),
            _cloudflared_container("ix-cf-photos-1", ["ix-cf-photos_default"]),  # not joined
            _cloudflared_container("ix-cf-old-1", ["tcop_cloudflared"], state="exited"),
            _cloudflared_container("web", ["tcop_cloudflared"], image="nginx"),
        ]
    )
    respx.get("http://ix-cf-media-1:2000/metrics").respond(text=METRICS)
    run(jobs.run_cloudflared, NOW)
    assert list(connectors()) == ["ix-cf-media-1"]
    assert check("cloudflared").status == "ok"
