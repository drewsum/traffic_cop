"""The LAN sensor's conntrack parsing, classification and aggregation (no network)."""

import ipaddress
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from tcop.sensor.conntrack import (
    DEFAULT_SUBNETS,
    IN,
    OUT,
    Aggregator,
    accounting,
    classify,
    parse_event,
    parse_ip_addr,
    parse_subnets,
)

FIXTURES = Path(__file__).parent / "fixtures" / "conntrack"
LINES = (FIXTURES / "events.txt").read_text().splitlines()
ADDRS = parse_ip_addr(
    json.loads((FIXTURES / "ip_addr.json").read_text()), parse_subnets(DEFAULT_SUBNETS)
)
AT = datetime(2026, 11, 28, 12, 0, 30, tzinfo=UTC)
ip = ipaddress.ip_address


def test_parse_event():
    new = parse_event(LINES[0])
    assert (new.kind, new.proto, str(new.src), str(new.dst), new.dport) == (
        "NEW", "tcp", "10.20.0.50", "10.20.0.10", 445,
    )  # fmt: skip
    assert new.bytes is None
    assert parse_event(LINES[1]) is None  # UPDATE isn't wanted
    gone = parse_event(LINES[2])
    assert gone.kind == "DESTROY" and gone.bytes == 2345 + 34567  # both directions
    assert parse_event(LINES[8]) is None  # icmp
    assert parse_event(LINES[9]).dport == 22  # with a -o timestamp prefix
    assert str(parse_event(LINES[10]).src) == "fe80::1234"
    assert parse_event(LINES[12]).bytes is None  # no accounting
    assert parse_event(LINES[13]) is None  # conntrack's exit banner
    assert parse_event("[NEW] tcp 6 src=nonsense dst=10.0.0.1 sport=1 dport=2") is None


def test_parse_ip_addr():
    assert ADDRS.nas == {ip("10.20.0.10"), ip("fe80::10")}
    assert [str(n) for n in ADDRS.containers] == ["172.17.0.0/16", "172.18.0.0/16"]


def test_classify():
    got = [classify(e, ADDRS) for e in map(parse_event, LINES) if e is not None]
    assert got == [
        (IN, ip("10.20.0.50"), 445),  # a LAN client to SMB
        (IN, ip("10.20.0.50"), 445),  # ... and its end
        (OUT, ip("11.1.2.3"), 443),  # a container out to the internet
        (OUT, ip("1.1.1.1"), 53),  # the NAS itself
        None,  # container to container
        None,  # container to the NAS (cloudflared reaching a service)
        None,  # the NAS to its router
        (IN, ip("10.20.0.51"), 22),
        (IN, ip("fe80::1234"), 445),
        None,  # an internet client (port forward): not the LAN
        (OUT, ip("1.1.1.1"), 53),
    ]


def test_aggregator_counts_connections_on_new_and_bytes_on_destroy():
    agg = Aggregator()
    for e in map(parse_event, LINES):
        if e is not None:
            agg.add(e, ADDRS, AT)
    rows = {(r["direction"], r["peer"], r["port"]): r for r in agg.take()}
    smb = rows[(IN, "10.20.0.50", 445)]
    assert smb["minute"] == "2026-11-28T12:00:00+00:00"
    assert (smb["connections"], smb["bytes"]) == (1, 36912)
    assert (rows[(OUT, "1.1.1.1", 53)]["connections"], rows[(OUT, "1.1.1.1", 53)]["bytes"]) == (
        1,
        None,
    )
    assert len(rows) == 5 and agg.events == 11 and agg.take() == []


def test_aggregator_without_outbound_and_when_full():
    agg = Aggregator(outbound=False, max_keys=1)
    for e in map(parse_event, LINES):
        if e is not None:
            agg.add(e, ADDRS, AT)
    rows = agg.take()
    assert [r["peer"] for r in rows] == ["10.20.0.50"]  # one key fits; outbound is off
    assert agg.dropped == 2  # the 10.20.0.51 and fe80::1234 flows
    agg.put_back(rows)
    agg.put_back(rows)  # a second failed send merges, it doesn't add keys
    assert agg.take()[0]["connections"] == 2


def test_accounting_and_subnets():
    assert accounting("1\n") is True and accounting("0\n") is False and accounting(None) is None
    with pytest.raises(ValueError, match="TCOP_SENSOR_SUBNETS"):
        parse_subnets("10.0.0.0/8,lan")
