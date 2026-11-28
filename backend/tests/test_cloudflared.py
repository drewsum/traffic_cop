"""Reading cloudflared's Prometheus metrics (no network)."""

from pathlib import Path

import pytest

from tcop.exposure.cloudflared import MetricsError, parse_prometheus, parse_targets, snapshot

METRICS = (Path(__file__).parent / "fixtures" / "cloudflared" / "metrics.txt").read_text()


def test_parse_prometheus():
    samples = parse_prometheus(
        '# HELP x y\nx 1\nlabelled{a="1",b="say \\"hi\\""} 2.5 1700000000\nbroken{ 3\nnan_ok NaN\n'
    )
    assert samples["x"] == [({}, 1.0)]
    assert samples["labelled"] == [({"a": "1", "b": 'say \\"hi\\"'}, 2.5)]
    assert "broken{" not in samples


def test_snapshot():
    snap = snapshot("media", "http://nas:2000/metrics", parse_prometheus(METRICS))
    assert snap.up and (snap.connections, snap.requests, snap.errors) == (4, 9132, 12)
    assert snap.concurrent == 2 and snap.rtt_ms == 23.5 and snap.version == "2026.11.0"
    assert snap.locations == ["mci01", "ord07", "ord11"]
    with pytest.raises(MetricsError, match="not cloudflared"):
        snapshot("x", "u", parse_prometheus("go_goroutines 5\n"))
    down = snapshot("x", "u", parse_prometheus("cloudflared_tunnel_ha_connections 0\n"))
    assert down.ok and not down.up and down.requests is None


def test_parse_targets():
    assert parse_targets(" media=http://nas:2000/metrics , http://192.0.2.10:2001 ,") == [
        ("media", "http://nas:2000/metrics"),
        ("192.0.2.10:2001", "http://192.0.2.10:2001/metrics"),
    ]
    assert parse_targets("") == []
    with pytest.raises(ValueError, match="expected"):
        parse_targets("media=nas:2000")
