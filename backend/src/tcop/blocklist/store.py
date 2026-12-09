"""The blocklist in the database: kept up to date from the findings, and read back with the
allowlist applied (for the feed, the API and the Cloudflare sync)."""

import contextlib
import ipaddress
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import and_, delete, func, or_, select
from sqlalchemy.orm import Session

from tcop import state
from tcop.blocklist.lists import Entry, Network, parse_network, subtract
from tcop.db.models import AllowEntry, BlockEntry, Finding, IpIntel

AUTO = "auto"
MANUAL = "manual"


@dataclass(frozen=True)
class Allowed:
    network: Network
    source: str  # list (the allowlist table) | settings (TCOP_ALLOW_IPS) | wan (the WAN IP)
    note: str
    id: int | None = None


def settings_allow(value: str) -> list[Network]:
    """TCOP_ALLOW_IPS. Raises ValueError naming a bad entry."""
    out = []
    for entry in (p.strip() for p in value.split(",")):
        if entry:
            try:
                out.append(parse_network(entry))
            except ValueError as exc:
                raise ValueError(f"bad TCOP_ALLOW_IPS entry {entry!r}") from exc
    return out


def allowed(session: Session, settings_nets: list[Network]) -> list[Allowed]:
    """Everything that's never blocked or scored: the allowlist, TCOP_ALLOW_IPS, and the
    NAS's own WAN IP (visits from home come from it)."""
    out = [
        Allowed(ipaddress.ip_network(a.network), "list", a.note, a.id)
        for a in session.scalars(select(AllowEntry).order_by(AllowEntry.network))
    ]
    out += [Allowed(n, "settings", "TCOP_ALLOW_IPS") for n in settings_nets]
    wan = (state.get(session, "wan") or {}).get("ip")
    if wan:
        with contextlib.suppress(ValueError):
            out.append(Allowed(ipaddress.ip_network(wan), "wan", "the NAS's WAN IP"))
    return out


def _reason(f: Finding) -> str:
    rules = (f.evidence or {}).get("rules") or []
    top = f": {rules[0]['summary']}" if rules else ""
    return f"{f.verdict.capitalize()} finding #{f.id}, score {f.score}{top}"[:500]


def populate(session: Session, now: datetime, ttl: timedelta, min_abuse_score: int = 0) -> Counter:
    """Add or refresh an auto entry for every malicious IP finding, and for every suspicious
    one whose AbuseIPDB confidence is at least ``min_abuse_score`` (0: malicious only),
    expiring ``ttl`` after the IP was last seen. A manual entry for the same network is left
    alone; an auto entry removed by hand stays removed unless its finding has scored again."""
    counts: Counter = Counter()
    condition = Finding.verdict == "malicious"
    if min_abuse_score > 0:
        confident = (
            select(IpIntel.ip)
            .where(
                func.host(IpIntel.ip) == Finding.subject,  # text compare: subject may be a host
                IpIntel.abuse_score >= min_abuse_score,
            )
            .exists()
        )
        condition = or_(condition, and_(Finding.verdict == "suspicious", confident))
    findings = session.scalars(select(Finding).where(Finding.kind == "ip", condition)).all()
    if not findings:
        return counts
    existing = {
        ipaddress.ip_network(b.network): b
        for b in session.scalars(
            select(BlockEntry).where(BlockEntry.network.in_([f.subject for f in findings]))
        )
    }
    for f in findings:
        try:
            net = ipaddress.ip_network(f.subject)
        except ValueError:
            continue
        expires = f.last_seen + ttl
        if expires <= now:
            continue
        entry = existing.get(net)
        if entry is None:
            session.add(
                BlockEntry(
                    network=str(net),
                    source=AUTO,
                    reason=_reason(f),
                    finding_id=f.id,
                    created_at=now,
                    updated_at=now,
                    expires_at=expires,
                )
            )
            counts["added"] += 1
            continue
        if entry.source != AUTO:
            continue
        if entry.removed_at is not None and f.updated_at > entry.removed_at:
            entry.removed_at = None  # it scored again after being removed
            counts["readded"] += 1
        if entry.expires_at != expires:
            entry.expires_at, entry.updated_at = expires, now
            entry.reason, entry.finding_id = _reason(f), f.id
    return counts


def expire(session: Session, now: datetime) -> int:
    """Delete entries past their expiry (removed auto entries too)."""
    result = session.execute(delete(BlockEntry).where(BlockEntry.expires_at <= now))
    return result.rowcount or 0


def current(session: Session, now: datetime) -> list[BlockEntry]:
    """Entries in force: not removed, not expired."""
    return list(
        session.scalars(
            select(BlockEntry)
            .where(
                BlockEntry.removed_at.is_(None),
                (BlockEntry.expires_at.is_(None)) | (BlockEntry.expires_at > now),
            )
            .order_by(BlockEntry.network)
        )
    )


def effective(session: Session, now: datetime, settings_nets: list[Network]) -> list[Entry]:
    """The blocklist as published: entries in force, minus everything allowed."""
    entries = [
        Entry(ipaddress.ip_network(b.network), b.source, b.reason) for b in current(session, now)
    ]
    return subtract(entries, [a.network for a in allowed(session, settings_nets)])
