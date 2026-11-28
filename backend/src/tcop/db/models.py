"""ORM models."""

import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    Float,
    Index,
    Integer,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import CIDR, INET, JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class AppSecret(Base):
    """Secrets the app generates for itself, such as the session signing key."""

    __tablename__ = "app_secrets"

    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class HealthCheck(Base):
    """The latest result of each check: Cloudflare ingest, tunnels, feeds, the backup, ..."""

    __tablename__ = "health"

    name: Mapped[str] = mapped_column(String(32), primary_key=True)
    status: Mapped[str] = mapped_column(String(16))  # ok | warning | error | disabled
    message: Mapped[str] = mapped_column(Text)
    details: Mapped[dict | None] = mapped_column(JSONB)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    # When the current warning or error started (NULL while healthy), and when it was notified.
    problem_since: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    alerted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Request(Base):
    """Requests to one zone in one minute, grouped by client and request (Cloudflare's
    httpRequestsAdaptiveGroups). Counts are Cloudflare's estimates: busy periods are sampled,
    and ``count`` and the byte sums are already scaled up by the sample interval."""

    __tablename__ = "requests"
    __table_args__ = (
        UniqueConstraint("zone_id", "minute", "key", name="uq_requests_bucket"),
        Index("ix_requests_minute", "minute"),
        Index("ix_requests_ip_minute", "ip", "minute"),
        Index("ix_requests_host_minute", "host", "minute"),
        Index("ix_requests_no_asn", "ip", postgresql_where=text("asn IS NULL")),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    zone_id: Mapped[str] = mapped_column(String(32))
    minute: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    ip: Mapped[str] = mapped_column(INET)
    country: Mapped[str | None] = mapped_column(String(8))  # ISO code; XX unknown, T1 Tor
    # From local GeoIP: the Free plan has no ASN in its analytics.
    asn: Mapped[int | None] = mapped_column(Integer)
    asn_org: Mapped[str | None] = mapped_column(Text)
    host: Mapped[str] = mapped_column(Text)  # lowercase, without a port
    path: Mapped[str] = mapped_column(Text)
    method: Mapped[str] = mapped_column(String(16))
    status: Mapped[int] = mapped_column(SmallInteger)
    ua: Mapped[str] = mapped_column(Text)
    count: Mapped[int] = mapped_column(Integer)
    bytes_out: Mapped[int] = mapped_column(BigInteger)  # edge response bytes
    bytes_in: Mapped[int] = mapped_column(BigInteger)  # edge request bytes
    sample_interval: Mapped[float] = mapped_column(Float)  # 1: every request was counted
    # A digest of ip, host, path, method, status and ua: one row per bucket.
    key: Mapped[uuid.UUID] = mapped_column(UUID)


class SecurityEvent(Base):
    """A request Cloudflare's security features acted on (blocked, challenged, logged)."""

    __tablename__ = "security_events"
    __table_args__ = (
        Index("ix_security_events_at", "at"),
        Index("ix_security_events_ip_at", "ip", "at"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    zone_id: Mapped[str] = mapped_column(String(32))
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    ray_id: Mapped[str] = mapped_column(String(32), unique=True)
    ip: Mapped[str] = mapped_column(INET)
    country: Mapped[str | None] = mapped_column(String(8))
    host: Mapped[str] = mapped_column(Text)
    path: Mapped[str] = mapped_column(Text)
    method: Mapped[str] = mapped_column(String(16))
    action: Mapped[str] = mapped_column(String(32))  # block, managed_challenge, log, ...
    source: Mapped[str] = mapped_column(String(32))  # firewallCustom, waf, securitylevel, ...
    rule_id: Mapped[str | None] = mapped_column(String(64))
    ua: Mapped[str] = mapped_column(Text)


class SyncCursor(Base):
    """How far each zone's dataset has been pulled from Cloudflare, so restarts resume."""

    __tablename__ = "sync_cursor"

    zone_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    dataset: Mapped[str] = mapped_column(String(32), primary_key=True)
    synced_until: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class AppState(Base):
    """Small bits of state the watcher keeps between runs (the last WAN check, which
    inventories have taken their first baseline)."""

    __tablename__ = "app_state"

    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict] = mapped_column(JSONB)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class Tunnel(Base):
    """A Cloudflare Tunnel in the account. Deleted tunnels stay, inactive."""

    __tablename__ = "tunnels"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    name: Mapped[str] = mapped_column(Text)
    # Cloudflare's: healthy | degraded | down | inactive. "deleted" once it's gone.
    status: Mapped[str] = mapped_column(String(16))
    connections: Mapped[int] = mapped_column(Integer)
    config_src: Mapped[str] = mapped_column(String(16))  # cloudflare (dashboard) | local
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    active: Mapped[bool] = mapped_column(Boolean)


class Hostname(Base):
    """A public hostname: a tunnel ingress rule, a DNS record pointing at a tunnel, or both.
    One row per hostname and path rule ("" for none)."""

    __tablename__ = "hostnames"
    __table_args__ = (UniqueConstraint("hostname", "path", name="uq_hostnames"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    hostname: Mapped[str] = mapped_column(Text)
    path: Mapped[str] = mapped_column(Text)
    tunnel_id: Mapped[str | None] = mapped_column(String(36))
    service: Mapped[str | None] = mapped_column(Text)  # http://192.168.1.10:8080
    in_ingress: Mapped[bool] = mapped_column(Boolean)
    in_dns: Mapped[bool] = mapped_column(Boolean)
    dns_tunnel_id: Mapped[str | None] = mapped_column(String(36))  # the CNAME's tunnel
    container_name: Mapped[str | None] = mapped_column(Text)
    container_image: Mapped[str | None] = mapped_column(Text)
    container_status: Mapped[str | None] = mapped_column(Text)
    # Cloudflare Access: public | bypass | partial | everyone | login; None until read.
    access: Mapped[str | None] = mapped_column(String(16))
    access_app: Mapped[str | None] = mapped_column(Text)
    # The admin UI it serves ("Portainer"), when it looks like one.
    admin_ui: Mapped[str | None] = mapped_column(Text)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    active: Mapped[bool] = mapped_column(Boolean)


class LanPort(Base):
    """A port open on the NAS: published by a running container, found by the LAN scan, or
    both."""

    __tablename__ = "lan_ports"
    __table_args__ = (UniqueConstraint("port", "proto", name="uq_lan_ports"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    port: Mapped[int] = mapped_column(Integer)
    proto: Mapped[str] = mapped_column(String(3))  # tcp | udp
    via_docker: Mapped[bool] = mapped_column(Boolean)
    via_scan: Mapped[bool] = mapped_column(Boolean)
    open: Mapped[bool] = mapped_column(Boolean)
    container_name: Mapped[str | None] = mapped_column(Text)
    container_image: Mapped[str | None] = mapped_column(Text)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class LanFlow(Base):
    """Connections in one minute from the conntrack sensor (docs/lan-traffic.md). ``in``: a
    LAN client (``peer``) to a NAS port; ``out``: the NAS to an internet address (``peer``)
    on its ``port``. ``bytes`` (both directions) is None without conntrack accounting."""

    __tablename__ = "lan_flows"
    __table_args__ = (
        UniqueConstraint("minute", "direction", "peer", "port", "proto", name="uq_lan_flows"),
        Index("ix_lan_flows_minute", "minute"),
        Index("ix_lan_flows_peer_minute", "peer", "minute"),
        Index("ix_lan_flows_port_minute", "port", "minute"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    minute: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    direction: Mapped[str] = mapped_column(String(3))  # in | out
    peer: Mapped[str] = mapped_column(INET)
    port: Mapped[int] = mapped_column(Integer)
    proto: Mapped[str] = mapped_column(String(3))  # tcp | udp
    connections: Mapped[int] = mapped_column(Integer)
    bytes: Mapped[int | None] = mapped_column(BigInteger)


class LanDevice(Base):
    """A LAN client the sensor has seen connect to the NAS, with its reverse DNS name."""

    __tablename__ = "lan_devices"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    ip: Mapped[str] = mapped_column(INET, unique=True)
    name: Mapped[str | None] = mapped_column(Text)
    name_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class WanPort(Base):
    """A port Shodan InternetDB has seen open on the WAN IP."""

    __tablename__ = "wan_ports"

    port: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    open: Mapped[bool] = mapped_column(Boolean)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ExposureEvent(Base):
    """A change to the exposed surface: a hostname added or removed, a tunnel down, a port
    opened, stale DNS found. Alerts (M7) pick up rows with no ``alerted_at``."""

    __tablename__ = "exposure_events"
    __table_args__ = (Index("ix_exposure_events_at", "at"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    kind: Mapped[str] = mapped_column(String(32))
    severity: Mapped[str] = mapped_column(String(16))  # info | warning | critical
    subject: Mapped[str] = mapped_column(Text)  # the hostname, tunnel or port
    message: Mapped[str] = mapped_column(Text)
    details: Mapped[dict | None] = mapped_column(JSONB)
    alerted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Feed(Base):
    """A threat feed: where it comes from and how its last download went."""

    __tablename__ = "feeds"

    name: Mapped[str] = mapped_column(String(32), primary_key=True)
    kind: Mapped[str] = mapped_column(String(16))  # malicious | tor
    urls: Mapped[list] = mapped_column(JSONB)
    entries: Mapped[int] = mapped_column(Integer)
    attempted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    ok_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))  # last success
    error: Mapped[str | None] = mapped_column(Text)  # the last attempt's, if it failed


class FeedEntry(Base):
    """A network (or single address) on a feed. Matched with ``network >>= ip`` through a
    GiST index."""

    __tablename__ = "feed_entries"
    __table_args__ = (
        UniqueConstraint("feed", "network", name="uq_feed_entries"),
        Index(
            "ix_feed_entries_network",
            "network",
            postgresql_using="gist",
            postgresql_ops={"network": "inet_ops"},
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    feed: Mapped[str] = mapped_column(String(32))
    network: Mapped[str] = mapped_column(CIDR)


class IpIntel(Base):
    """What's known about an IP beyond its traffic: GeoIP country and network, and its
    AbuseIPDB report (looked up only for IPs that look bad, cached for a week)."""

    __tablename__ = "ip_intel"

    ip: Mapped[str] = mapped_column(INET, primary_key=True)
    country: Mapped[str | None] = mapped_column(String(8))
    asn: Mapped[int | None] = mapped_column(Integer)
    asn_org: Mapped[str | None] = mapped_column(Text)
    geo_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    abuse_score: Mapped[int | None] = mapped_column(SmallInteger)  # confidence, 0-100
    abuse_reports: Mapped[int | None] = mapped_column(Integer)
    abuse_users: Mapped[int | None] = mapped_column(Integer)  # distinct reporters
    abuse_last_reported: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    abuse_usage: Mapped[str | None] = mapped_column(Text)  # "Data Center/Web Hosting/Transit"
    abuse_isp: Mapped[str | None] = mapped_column(Text)
    abuse_domain: Mapped[str | None] = mapped_column(Text)
    abuse_is_tor: Mapped[bool | None] = mapped_column(Boolean)
    abuse_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Finding(Base):
    """An IP (or, for a traffic spike, a hostname) that crossed the suspicious score. One
    row per subject: open until acknowledged, and reopened if it comes back and scores
    again. ``score``, ``verdict`` and ``evidence`` are from its worst window."""

    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("kind", "subject", name="uq_findings_subject"),
        Index("ix_findings_status_last_seen", "status", "last_seen"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    kind: Mapped[str] = mapped_column(String(8))  # ip | host | lan | lan_port | outbound
    subject: Mapped[str] = mapped_column(Text)  # the IP or hostname
    status: Mapped[str] = mapped_column(String(16))  # open | acknowledged
    verdict: Mapped[str] = mapped_column(String(16))  # suspicious | malicious
    score: Mapped[int] = mapped_column(Integer)
    evidence: Mapped[dict] = mapped_column(JSONB)
    opened_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    acked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # When it was last notified (M7). Cleared when it reopens or turns malicious.
    alerted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    reopened: Mapped[int] = mapped_column(Integer, server_default="0")


class BlockEntry(Base):
    """An IP or network on the blocklist: ``auto`` from a malicious finding (expiring
    TCOP_BLOCK_TTL_DAYS after the IP was last seen) or ``manual``. Removing an auto entry by
    hand leaves it here with ``removed_at``, so it isn't added straight back; it comes back
    only if its finding scores again."""

    __tablename__ = "blocklist"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    network: Mapped[str] = mapped_column(CIDR, unique=True)
    source: Mapped[str] = mapped_column(String(8))  # auto | manual
    reason: Mapped[str] = mapped_column(Text)
    finding_id: Mapped[int | None] = mapped_column(BigInteger)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))  # None: never
    removed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AllowEntry(Base):
    """An IP or network that is never blocked or scored."""

    __tablename__ = "allowlist"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    network: Mapped[str] = mapped_column(CIDR, unique=True)
    note: Mapped[str] = mapped_column(Text, server_default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class Notification(Base):
    """Everything sent (or tried) through Apprise: alerts, digests, tests."""

    __tablename__ = "notifications"
    __table_args__ = (Index("ix_notifications_created_at", "created_at"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    kind: Mapped[str] = mapped_column(String(16))  # finding | exposure | health | digest | test
    title: Mapped[str] = mapped_column(Text)
    body: Mapped[str] = mapped_column(Text)
    ok: Mapped[bool] = mapped_column(Boolean)
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
