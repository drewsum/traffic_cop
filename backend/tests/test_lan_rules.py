"""LAN detection rules on fixture flows (no database)."""

from datetime import UTC, datetime, timedelta

from tcop.detect.lan import (
    IN,
    LAN,
    LAN_PORT,
    LAN_RULES,
    OUT,
    OUTBOUND,
    Flow,
    LanConfig,
    LanContext,
    lan_brute_force,
    lan_new_device,
    lan_port_scan,
    lan_spike,
    outbound_bad_ip,
)
from tcop.detect.score import parse_weights, score

UNTIL = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)
SINCE = UNTIL - timedelta(hours=24)
AT = UNTIL - timedelta(hours=2)
CLIENT = "10.20.0.50"


def flow(peer=CLIENT, port=445, minute=AT, n=1, direction=IN, proto="tcp", b=None) -> Flow:
    return Flow(minute, direction, peer, port, proto, n, b)


def ctx(flows, **kw) -> LanContext:
    return LanContext(since=SINCE, until=UNTIL, flows=flows, **kw)


def test_new_device_waits_out_the_learning_day():
    flows = [flow(), flow(port=22)]
    seen = {CLIENT: AT}
    assert list(lan_new_device(ctx(flows, first_seen=seen))) == []  # no sensor start known
    early = ctx(flows, first_seen=seen, learning_until=AT + timedelta(hours=1))
    assert list(lan_new_device(early)) == []  # everything's new on the first day
    hits = list(
        lan_new_device(ctx(flows, first_seen=seen, learning_until=SINCE, names={CLIENT: "laptop"}))
    )
    assert [(h.kind, h.subject, h.points) for h in hits] == [(LAN, CLIENT, 10)]
    assert "laptop (10.20.0.50)" in hits[0].summary and hits[0].details["ports"] == [22, 445]
    old = ctx(flows, first_seen={CLIENT: SINCE - timedelta(days=3)}, learning_until=SINCE)
    assert list(lan_new_device(old)) == []


def test_port_scan():
    scan = [flow(port=p, minute=AT + timedelta(seconds=p)) for p in range(1, 21)]
    (hit,) = lan_port_scan(ctx(scan))
    assert (hit.subject, hit.points, hit.details["ports_touched"]) == (CLIENT, 60, 20)
    # The same ports spread over hours aren't a scan.
    slow = [flow(port=p, minute=AT - timedelta(hours=p)) for p in range(1, 21)]
    assert list(lan_port_scan(ctx(slow))) == []
    big = [flow(port=p, minute=AT) for p in range(1, 101)]
    assert next(iter(lan_port_scan(ctx(big)))).points == 100


def test_brute_force_on_login_ports_only():
    tries = [flow(port=22, n=10, minute=AT + timedelta(minutes=m)) for m in range(4)]
    (hit,) = lan_brute_force(ctx(tries))
    assert hit.details == {
        "port": 22, "service": "SSH", "connections": 40, "at": AT.isoformat(),
    }  # fmt: skip
    web = [flow(port=8096, n=100)]
    assert list(lan_brute_force(ctx(web))) == []
    assert list(lan_brute_force(ctx(tries, config=LanConfig(brute_force_threshold=50)))) == []


def _hourly(base: int, now: int, days=7) -> dict:
    hour = UNTIL - timedelta(hours=3)
    out = {hour - timedelta(days=d): (base, 0) for d in range(1, days + 1)}
    out[hour] = (now, 0)
    return out


def test_spike():
    hour = UNTIL - timedelta(hours=3)
    flows = [flow(minute=hour + timedelta(minutes=5), n=900, peer="10.20.0.60")]
    (hit,) = lan_spike(ctx(flows, hourly={"tcp/445": _hourly(100, 1000)}))
    assert (hit.kind, hit.subject) == (LAN_PORT, "tcp/445")
    assert hit.details["hours"][0]["top_clients"] == [{"ip": "10.20.0.60", "connections": 900}]
    assert list(lan_spike(ctx([], hourly={"tcp/445": _hourly(100, 300)}))) == []  # 3x isn't 5x
    assert list(lan_spike(ctx([], hourly={"tcp/445": _hourly(10, 400)}))) == []  # too quiet
    assert list(lan_spike(ctx([], hourly={"tcp/445": _hourly(100, 1000, days=2)}))) == []
    acked = ctx([], hourly={"tcp/445": _hourly(100, 1000)}, port_acked={"tcp/445": UNTIL})
    assert list(lan_spike(acked)) == []


def test_outbound_bad_ip():
    flows = [
        flow(peer="11.1.2.3", port=4444, direction=OUT, n=3),
        flow(peer="1.1.1.1", port=53, direction=OUT, proto="udp"),
        flow(peer="11.1.2.3", port=4444),  # inbound flows never count here
    ]
    one = list(outbound_bad_ip(ctx(flows, feeds={"11.1.2.3": ["firehol_level1"]})))
    assert [(h.kind, h.subject, h.points) for h in one] == [(OUTBOUND, "11.1.2.3", 60)]
    assert one[0].details["connections"] == 3
    two = next(iter(outbound_bad_ip(ctx(flows, feeds={"11.1.2.3": ["a", "b"]}))))
    assert two.points == 100


def test_scoring_and_weights():
    tries = [flow(port=22, n=200, minute=AT)]
    scores = score(ctx(tries), parse_weights(""), LAN_RULES)
    assert scores[(LAN, CLIENT)].score == 100
    off = score(ctx(tries), parse_weights("lan_brute_force=0"), LAN_RULES)
    assert off == {}
