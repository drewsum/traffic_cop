"""Exposure parsing, container matching, port classification and the scanners (no network)."""

import asyncio
import json
from pathlib import Path

import httpx
import pytest
import respx
from cf_helpers import fixture

from tcop.db.models import Hostname
from tcop.exposure import lan, wan
from tcop.exposure.cloudflare import (
    host_matches,
    parse_ingress,
    parse_tunnel_records,
    parse_tunnels,
)
from tcop.exposure.docker import is_nas, match_service, parse_containers, parse_service
from tcop.exposure.store import tunneled_ports

FIXTURES = Path(__file__).parent / "fixtures"
NAS = "192.168.1.10"


def containers():
    rows = json.loads((FIXTURES / "docker" / "containers.json").read_text(encoding="utf-8"))
    return parse_containers(rows)


def by_name(name):
    return next(c for c in containers() if c.name == name)


def test_tunnels_and_their_ingress_rules():
    tunnels = parse_tunnels(fixture("tunnels.json")["result"])
    assert len(tunnels) == 5
    assert {t.status for t in tunnels} == {"healthy"}
    assert tunnels[0].connections == 4 and tunnels[0].config_src == "cloudflare"

    configs = fixture("tunnel_configurations.json")
    rules = [r for tid, body in configs.items() for r in parse_ingress(tid, body["result"])]
    # The http_status:404 catch-all of each tunnel isn't a hostname.
    assert len(rules) == 5
    camaro = next(r for r in rules if r.hostname == "camaro.example.com")
    assert camaro.service == "http://192.168.1.10:8092" and camaro.path == ""


def test_ingress_hostnames_are_normalized_and_keep_paths():
    rules = parse_ingress(
        "t",
        {"config": {"ingress": [{"hostname": "API.Example.com.", "path": "/v1", "service": "x"}]}},
    )
    assert (rules[0].hostname, rules[0].path) == ("api.example.com", "/v1")


def test_only_cnames_to_a_tunnel_count_as_tunnel_records():
    records = parse_tunnel_records(fixture("dns_records.json")["result"])
    assert len(records) == 6
    old = next(r for r in records if r.hostname == "old.example.com")
    assert old.tunnel_id == "00000000-0000-4000-8000-000000000009"


def test_wildcards_cover_one_level_of_subdomains():
    assert host_matches("*.example.com", "a.example.com")
    assert host_matches("a.example.com", "a.example.com")
    assert not host_matches("a.example.com", "b.example.com")
    assert not host_matches("*.example.com", "example.com")


def test_containers_are_parsed_with_every_name_they_answer_to():
    immich = by_name("ix-immich-server-1")
    assert immich.running and immich.image.startswith("ghcr.io/immich-app/")
    assert {"ix-immich-server-1", "immich-server"} <= immich.names
    # Published on IPv4 and IPv6: one port.
    assert [(p.port, p.private, p.proto) for p in immich.ports] == [(32770, 2283, "tcp")]
    assert by_name("satdump-web-1").ports == ()
    plex = {(p.port, p.proto) for p in by_name("ix-plex-1").ports}
    assert plex == {(32400, "tcp"), (1900, "udp")}


@pytest.mark.parametrize(
    ("service", "expected"),
    [
        ("http://192.168.1.10:8092", ("192.168.1.10", 8092)),
        ("https://nas.lan", ("nas.lan", 443)),
        ("ssh://localhost:22", ("localhost", 22)),
        ("tcp://db:5432", ("db", 5432)),
        ("http_status:404", None),
        ("unix:/var/run/app.sock", None),
        ("hello_world", None),
        (None, None),
    ],
)
def test_parse_service(service, expected):
    assert parse_service(service) == expected


def test_is_nas():
    assert is_nas("localhost", NAS) and is_nas("host.docker.internal", None)
    assert is_nas(NAS, NAS) and not is_nas("192.168.1.20", NAS)
    # Without TCOP_NAS_HOST, any IP might be the NAS, but a name isn't assumed to be.
    assert is_nas("192.168.1.20", None) and not is_nas("printer.lan", None)


def test_services_are_matched_to_containers():
    cs = containers()

    def name(service, nas=NAS):
        m = match_service(service, cs, nas)
        return (m.container.name, m.port) if m else None

    # By the port it publishes on the NAS.
    assert name("http://192.168.1.10:32770") == ("ix-immich-server-1", 2283)
    assert name("http://localhost:8092") == ("camaro-web-1", 80)
    # By container name or IP on a Docker network.
    assert name("http://camaro-web-1:80") == ("camaro-web-1", 80)
    assert name("http://172.16.8.2:80") == ("photo-home-web-1", 80)
    # Another machine on the LAN, or a stopped container (no published ports): no match.
    assert name("http://192.168.1.20:8092") is None
    assert name("http://192.168.1.10:40081") is None
    assert name("http://192.168.1.10:1900") is None  # published for UDP only
    assert name("http_status:404") is None


def _host(hostname, service, active=True, in_ingress=True):
    return Hostname(
        hostname=hostname, path="", service=service, active=active, in_ingress=in_ingress
    )


def test_tunneled_ports_are_those_an_ingress_rule_points_at():
    hosts = [
        _host("photos.example.com", "http://192.168.1.10:32770"),
        _host("camaro.example.com", "http://localhost:8092"),
        _host("other.example.com", "http://192.168.1.20:9000"),  # another machine
        _host("app.example.com", "http://immich-server:2283"),  # by container name
        _host("gone.example.com", "http://192.168.1.10:5000", active=False),
        _host("stale.example.com", None, in_ingress=False),
    ]
    assert tunneled_ports(hosts, NAS) == {
        32770: ["photos.example.com"],
        8092: ["camaro.example.com"],
    }


def test_port_specs():
    assert lan.parse_ports("22, 80,8000-8002,,80") == [22, 80, 8000, 8001, 8002]
    for bad in ("0", "70000", "90-80", "22-", "http"):
        with pytest.raises(ValueError):
            lan.parse_ports(bad)
    assert 22 in lan.DEFAULT_PORTS and 445 in lan.DEFAULT_PORTS and len(lan.DEFAULT_PORTS) > 50


def test_the_scan_reports_ports_that_accept_a_connection():
    open_ports = {22, 443}
    tried = []

    async def connect(host, port):
        tried.append((host, port))
        if port == 8080:
            await asyncio.sleep(10)  # a filtered port: times out
        if port not in open_ports:
            raise ConnectionRefusedError

    found = asyncio.run(lan.scan(NAS, [22, 80, 443, 8080], timeout=0.05, connect=connect))
    assert found == {22, 443}
    assert sorted(p for _, p in tried) == [22, 80, 443, 8080]


def test_the_wan_ip_comes_from_cloudflares_trace():
    text = (FIXTURES / "wan" / "trace.txt").read_text(encoding="utf-8")
    assert wan.parse_trace(text) == "203.0.113.7"
    assert wan.parse_trace("h=1.1.1.1\n") is None


@respx.mock
def test_the_wan_check_reads_internetdb():
    respx.get(wan.TRACE_URL).respond(text=(FIXTURES / "wan" / "trace.txt").read_text())
    db = json.loads((FIXTURES / "wan" / "internetdb.json").read_text())
    route = respx.get("https://internetdb.shodan.io/203.0.113.7").respond(json=db)

    async def check():
        async with httpx.AsyncClient() as client:
            return await wan.check(client)

    report = asyncio.run(check())
    assert report.ip == "203.0.113.7" and report.ports == [8443, 32400]
    assert report.vulns == ["CVE-2025-34158"]

    # Nothing known about the IP: no open ports.
    route.respond(404, json={"detail": "No information available"})
    assert asyncio.run(check()).ports == []

    route.mock(side_effect=httpx.ConnectError("down"))
    with pytest.raises(wan.WanError):
        asyncio.run(check())
