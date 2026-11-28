"""Keep a Cloudflare custom IP list in step with the blocklist (TCOP_CF_BLOCK_LIST_ID).

A WAF custom rule (``ip.src in $traffic_cop_block`` -> Block) does the blocking; this only
fills the list. Items this app added carry a comment starting ``traffic_cop``, and only
those are ever removed, so anything added to the list by hand stays. Changes go through the
Lists API's bulk operations, one at a time (Cloudflare allows one pending per account).
"""

import ipaddress
import logging
from dataclasses import dataclass, field

from tcop.blocklist.lists import Entry, Network, label
from tcop.cloudflare import Cloudflare, CloudflareError

log = logging.getLogger(__name__)

TAG = "traffic_cop"
PAGE = 500  # the most list items one call returns
CHUNK = 1000  # items per bulk operation
WAIT_SECONDS = 120.0


@dataclass
class Item:
    id: str
    network: Network
    ours: bool


@dataclass
class Plan:
    add: list[Entry] = field(default_factory=list)
    remove: list[Item] = field(default_factory=list)
    kept: int = 0  # entries already in the list
    dropped: int = 0  # entries left out to stay within TCOP_CF_BLOCK_LIST_MAX


def comment(entry: Entry) -> str:
    return f"{TAG} {entry.source}: {entry.reason}"[:200]


def plan(desired: list[Entry], items: list[Item], limit: int) -> Plan:
    """What to add and remove so the list holds ``desired`` (manual entries first if it
    has to be cut to ``limit``), leaving items not ours alone."""
    foreign = {i.network for i in items if not i.ours}
    room = max(limit - len(foreign), 0)
    ordered = sorted(desired, key=lambda e: e.source != "manual")
    wanted = [e for e in ordered if e.network not in foreign]
    out = Plan(dropped=max(len(wanted) - room, 0))
    wanted = wanted[:room]
    want = {e.network for e in wanted}
    have = {i.network for i in items if i.ours}
    out.add = [e for e in wanted if e.network not in have]
    out.remove = [i for i in items if i.ours and i.network not in want]
    out.kept = len(want & have) + len({e.network for e in ordered} & foreign)
    return out


class ListSync:
    def __init__(self, cf: Cloudflare, account_id: str, list_id: str) -> None:
        self.cf = cf
        self.base = f"/accounts/{account_id}/rules/lists"
        self.list_id = list_id

    async def info(self) -> dict:
        body = await self.cf.send("GET", f"{self.base}/{self.list_id}")
        return body.get("result") or {}

    async def items(self) -> list[Item]:
        out: list[Item] = []
        cursor = None
        while True:
            params: dict = {"per_page": PAGE}
            if cursor:
                params["cursor"] = cursor
            body = await self.cf.send("GET", f"{self.base}/{self.list_id}/items", params=params)
            for raw in body.get("result") or []:
                try:
                    net = ipaddress.ip_network(raw.get("ip", ""), strict=False)
                except ValueError:
                    continue  # not an IP item
                ours = str(raw.get("comment") or "").startswith(TAG)
                out.append(Item(str(raw["id"]), net, ours))
            cursor = ((body.get("result_info") or {}).get("cursors") or {}).get("after")
            if not cursor:
                return out

    async def _wait(self, body: dict) -> None:
        op = (body.get("result") or {}).get("operation_id")
        if not op:
            return
        waited, delay = 0.0, 1.0
        while waited < WAIT_SECONDS:
            res = await self.cf.send("GET", f"{self.base}/bulk_operations/{op}")
            status = (res.get("result") or {}).get("status")
            if status == "completed":
                return
            if status == "failed":
                error = (res.get("result") or {}).get("error", "")
                raise CloudflareError(f"Cloudflare list update failed: {error}")
            await self.cf._sleep(delay)
            waited += delay
            delay = min(delay * 2, 10.0)
        raise CloudflareError("Cloudflare list update is still pending after 2 minutes")

    async def add(self, entries: list[Entry]) -> None:
        for i in range(0, len(entries), CHUNK):
            chunk = entries[i : i + CHUNK]
            body = await self.cf.send(
                "POST",
                f"{self.base}/{self.list_id}/items",
                json=[{"ip": label(e.network), "comment": comment(e)} for e in chunk],
            )
            await self._wait(body)

    async def remove(self, items: list[Item]) -> None:
        for i in range(0, len(items), CHUNK):
            chunk = items[i : i + CHUNK]
            body = await self.cf.send(
                "DELETE",
                f"{self.base}/{self.list_id}/items",
                json={"items": [{"id": it.id} for it in chunk]},
            )
            await self._wait(body)


async def sync(sync: ListSync, desired: list[Entry], limit: int) -> tuple[dict, Plan]:
    """Bring the list in line; returns the list's details and what was done."""
    info = await sync.info()
    if info.get("kind") not in (None, "ip"):
        raise CloudflareError(
            f"Cloudflare list {info.get('name', sync.list_id)!r} is a {info.get('kind')} list, "
            "not an IP list"
        )
    p = plan(desired, await sync.items(), limit)
    # Removals first, so additions have room.
    if p.remove:
        await sync.remove(p.remove)
    if p.add:
        await sync.add(p.add)
    return info, p
