"""ORM models."""

import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    DateTime,
    Float,
    Index,
    Integer,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import INET, JSONB, UUID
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
