"""Composing notifications (no database, nothing sent)."""

from datetime import UTC, datetime

from tcop.config import Settings
from tcop.db.models import ExposureEvent, Finding, HealthCheck, IpIntel
from tcop.notify import Notifier, compose_exposure, compose_findings, compose_health

NOW = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)


def notifier(public_url: str | None = "http://nas:8020/") -> Notifier:
    return Notifier(Settings(database_url="postgresql://x/y", public_url=public_url))


def finding(subject="11.0.0.1", verdict="malicious", score=120, kind="ip", id_=7, reopened=0):
    return Finding(
        id=id_, kind=kind, subject=subject, verdict=verdict, score=score, reopened=reopened,
        evidence={
            "rules": [
                {"rule": "scanner_ua", "points": 60, "summary": "sqlmap user agent"},
                {"rule": "exploit_path", "points": 40, "summary": "probed /.env, /.git/config"},
                {"rule": "geo", "points": 10, "summary": "from CN"},
                {"rule": "cf_blocked", "points": 5, "summary": "blocked by Cloudflare"},
            ],
            "requests": 1234,
            "hosts": ["app.test", "vault.test"],
        },
    )  # fmt: skip


def test_one_malicious_ip():
    intel = IpIntel(ip="11.0.0.1", country="DE", asn=24940, asn_org="Hetzner Online GmbH")
    title, body, level = compose_findings([(finding(), intel)], notifier())
    assert title == "Traffic Cop: malicious IP 11.0.0.1"
    assert level == "failure"
    assert "From: DE, AS24940 Hetzner Online GmbH" in body
    assert "Hostnames: app.test, vault.test" in body
    assert "Requests: 1,234 in the window" in body
    assert "• sqlmap user agent (+60)" in body and "• from CN (+10)" in body
    assert "blocked by Cloudflare" not in body  # the top three reasons only
    assert "on the blocklist" in body
    assert body.endswith("http://nas:8020/#/threats/7")


def test_a_suspicious_host_spike_without_links_or_intel():
    f = finding(subject="app.test", verdict="suspicious", score=40, kind="host", reopened=1)
    f.evidence = {"rules": [{"rule": "volume_spike", "points": 40, "summary": "4,459 requests"}]}
    title, body, level = compose_findings([(f, None)], notifier(None))
    assert title == "Traffic Cop: suspicious traffic spike on app.test (back again)"
    assert level == "warning"
    assert "From:" not in body and "http" not in body and "blocklist" not in body


def test_many_findings_go_in_one_message():
    rows = [(finding(subject=f"11.0.0.{i}", id_=i), None) for i in range(12)]
    rows.append((finding(subject="11.0.1.1", verdict="suspicious", score=50), None))
    title, body, _ = compose_findings(rows, notifier())
    assert title == "Traffic Cop: 12 malicious, 1 suspicious findings"
    assert body.count("• [") == 10 and "…and 3 more" in body
    assert "• [malicious] 11.0.0.0: sqlmap user agent (+60)" in body
    assert body.endswith("http://nas:8020/#/threats")


def test_exposure_changes():
    one = ExposureEvent(at=NOW, kind="wan_port_opened", severity="critical", subject="22",
                        message="Port 22 is open on the WAN IP.")  # fmt: skip
    title, body, level = compose_exposure([one], notifier())
    assert (title, level) == ("Traffic Cop: Port 22 is open on the WAN IP.", "failure")
    two = ExposureEvent(at=NOW, kind="hostname_added", severity="info", subject="x.test",
                        message="x.test is exposed.")  # fmt: skip
    title, body, level = compose_exposure([one, two], notifier())
    assert title == "Traffic Cop: 2 exposure changes" and level == "failure"
    assert "• [info] x.test is exposed." in body and body.endswith("#/exposure")


def test_health():
    bad = HealthCheck(name="cloudflare", status="error", message="token rejected")
    ok = HealthCheck(name="feeds", status="ok", message="6 feeds")
    title, body, level = compose_health([(bad, bad.message)], [(ok, ok.message)], notifier())
    assert title == "Traffic Cop: Cloudflare traffic needs attention" and level == "warning"
    assert "• The threat feeds is working again." in body
    title, _, level = compose_health([], [(ok, ok.message)], notifier())
    assert title == "Traffic Cop: The threat feeds working again" and level == "success"
