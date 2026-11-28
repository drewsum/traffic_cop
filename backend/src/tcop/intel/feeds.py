"""Free IP reputation feeds: downloaded daily, stored as networks, matched in Postgres.

Each feed is a list of addresses and networks, one per line, in one of the usual formats:
plain lines with ``#`` or ``;`` comments (FireHOL, blocklist.de, CINS, ET, Tor) or JSON
lines (Spamhaus DROP). Matching is ``feed_entries.network >>= ip``, which a GiST index
answers without scanning.

A feed is ``malicious`` (a hit counts against an IP) or ``tor`` (the Tor exit list: tagged
only, since Tor users aren't attackers by default).
"""

import ipaddress
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime

import httpx
from sqlalchemy import delete, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from tcop.db.models import Feed, FeedEntry

MALICIOUS = "malicious"
TOR = "tor"


@dataclass(frozen=True)
class FeedDef:
    name: str
    kind: str  # malicious | tor
    urls: tuple[str, ...]


BUILTIN: dict[str, FeedDef] = {
    f.name: f
    for f in (
        FeedDef(
            "firehol_level1",
            MALICIOUS,
            (
                "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/"
                "firehol_level1.netset",
            ),
        ),
        FeedDef(
            "spamhaus_drop",
            MALICIOUS,
            (
                "https://www.spamhaus.org/drop/drop_v4.json",
                "https://www.spamhaus.org/drop/drop_v6.json",
            ),
        ),
        FeedDef("blocklist_de", MALICIOUS, ("https://lists.blocklist.de/lists/all.txt",)),
        FeedDef("cins_army", MALICIOUS, ("https://cinsscore.com/list/ci-badguys.txt",)),
        FeedDef(
            "et_compromised",
            MALICIOUS,
            ("https://rules.emergingthreats.net/blockrules/compromised-ips.txt",),
        ),
        FeedDef("tor_exits", TOR, ("https://check.torproject.org/torbulkexitlist",)),
    )
}

_NAME = re.compile(r"^[a-z0-9_]{1,32}$")
# Shorter prefixes than these would flag a large part of the internet: a broken feed.
MIN_PREFIX = {4: 8, 6: 16}


def configured(feeds: str, extra: str) -> list[FeedDef]:
    """The feeds TCOP_INTEL_FEEDS and TCOP_INTEL_EXTRA_FEEDS ask for. Blank feeds: every
    built-in one; ``none``: none. Extras are ``name=url`` pairs, comma separated, and count
    as malicious. Raises ValueError naming what's wrong."""
    names = [n.strip().lower() for n in feeds.split(",") if n.strip()]
    if not names:
        chosen = list(BUILTIN.values())
    elif names == ["none"]:
        chosen = []
    else:
        unknown = [n for n in names if n not in BUILTIN]
        if unknown:
            raise ValueError(
                f"unknown feed(s) in TCOP_INTEL_FEEDS: {', '.join(unknown)} "
                f"(known: {', '.join(BUILTIN)})"
            )
        chosen = [BUILTIN[n] for n in dict.fromkeys(names)]
    for pair in (p.strip() for p in extra.split(",")):
        if not pair:
            continue
        name, sep, url = (s.strip() for s in pair.partition("="))
        name = name.lower()
        if not sep or not _NAME.match(name) or not url.startswith(("http://", "https://")):
            raise ValueError(
                f"bad TCOP_INTEL_EXTRA_FEEDS entry {pair!r}: use name=https://..., the name "
                "in lowercase letters, digits and _"
            )
        if any(f.name == name for f in chosen):
            raise ValueError(f"TCOP_INTEL_EXTRA_FEEDS: {name} is already a feed")
        chosen.append(FeedDef(name, MALICIOUS, (url,)))
    return chosen


def _token(line: str) -> str | None:
    line = line.strip()
    if not line:
        return None
    if line.startswith("{"):
        try:
            value = json.loads(line).get("cidr")
        except (ValueError, AttributeError):
            return None
        return value if isinstance(value, str) else None
    line = re.split(r"[#;]", line, maxsplit=1)[0].strip()
    return line.split()[0] if line else None


def parse(body: str) -> tuple[list[str], int]:
    """The networks in a feed, normalized and deduplicated, and how many lines were
    skipped (not an address, private or reserved space, or implausibly large)."""
    nets: dict[str, None] = {}
    skipped = 0
    for line in body.splitlines():
        token = _token(line)
        if token is None:
            continue
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError:
            skipped += 1
            continue
        # FireHOL level1 includes the bogons (10/8, 192.168/16, ...): matching those would
        # flag the LAN. Visitors through Cloudflare always have global addresses.
        if not net.is_global or net.prefixlen < MIN_PREFIX[net.version]:
            skipped += 1
            continue
        nets[str(net)] = None
    return list(nets), skipped


class FeedError(Exception):
    pass


async def download(client: httpx.AsyncClient, feed: FeedDef) -> list[str]:
    """Every network in the feed, from all its URLs. Raises FeedError."""
    nets: dict[str, None] = {}
    for url in feed.urls:
        try:
            resp = await client.get(url)
            resp.raise_for_status()
        except httpx.HTTPStatusError as exc:
            raise FeedError(f"{url}: HTTP {exc.response.status_code}") from exc
        except httpx.HTTPError as exc:
            raise FeedError(f"{url}: {exc.__class__.__name__} {exc}".strip()) from exc
        found, _ = parse(resp.text)
        if not found:
            raise FeedError(f"{url}: no addresses in the response")
        nets.update(dict.fromkeys(found))
    return list(nets)


INSERT_BATCH = 10_000


def store(session: Session, feed: FeedDef, nets: list[str], now: datetime) -> None:
    """Replace the feed's entries and mark it fresh. Run inside a transaction, so the old
    list stays until the new one is complete."""
    session.execute(delete(FeedEntry).where(FeedEntry.feed == feed.name))
    for i in range(0, len(nets), INSERT_BATCH):
        batch = nets[i : i + INSERT_BATCH]
        session.execute(insert(FeedEntry), [{"feed": feed.name, "network": n} for n in batch])
    _upsert(session, feed, now, entries=len(nets), ok_at=now, error=None)


def record_failure(session: Session, feed: FeedDef, now: datetime, error: str) -> None:
    """Note a failed download; the entries from the last good one stay."""
    _upsert(session, feed, now, error=error)


def _upsert(session: Session, feed: FeedDef, now: datetime, **values) -> None:
    row = {"name": feed.name, "kind": feed.kind, "urls": list(feed.urls), "attempted_at": now}
    row |= values
    stmt = insert(Feed).values(**({"entries": 0} | row))
    session.execute(
        stmt.on_conflict_do_update(
            index_elements=["name"], set_={k: stmt.excluded[k] for k in row if k != "name"}
        )
    )


def drop_unconfigured(session: Session, keep: Iterable[str]) -> list[str]:
    """Delete feeds no longer configured, with their entries. Returns their names."""
    keep = list(keep)
    gone = list(session.scalars(select(Feed.name).where(Feed.name.not_in(keep))))
    if gone:
        session.execute(delete(FeedEntry).where(FeedEntry.feed.in_(gone)))
        session.execute(delete(Feed).where(Feed.name.in_(gone)))
    return gone


_HITS = text("""
    SELECT x.ip, f.feed, fd.kind
    FROM unnest(CAST(:ips AS inet[])) AS x(ip)
    JOIN feed_entries f ON f.network >>= x.ip
    JOIN feeds fd ON fd.name = f.feed
    GROUP BY x.ip, f.feed, fd.kind
    ORDER BY x.ip, f.feed
""")


@dataclass(frozen=True)
class Hit:
    feed: str
    kind: str


def hits(session: Session, ips: Iterable[str]) -> dict[str, list[Hit]]:
    """The feeds each IP is on (IPs on none are left out)."""
    ips = list(dict.fromkeys(ips))
    found: dict[str, list[Hit]] = {}
    if not ips:
        return found
    for ip, feed, kind in session.execute(_HITS, {"ips": ips}):
        found.setdefault(str(ip), []).append(Hit(feed, kind))
    return found
