"""The blocklist's pure parts and the Cloudflare list sync (respx stands in for Cloudflare)."""

import asyncio
import ipaddress
import json
import logging

import httpx
import pytest
import respx
from cf_helpers import no_sleep

from tcop.api.blocklist import RedactToken
from tcop.blocklist import cfsync, lists
from tcop.blocklist.lists import Entry
from tcop.cloudflare import API, Cloudflare, CloudflareError

net = ipaddress.ip_network


def e(n: str, source: str = "auto") -> Entry:
    return Entry(net(n), source, "why")


@pytest.mark.parametrize("value", ["11.0.0.1", "11.0.0.0/8", "2a01:4f8::1", "2a01:4f8::/32"])
def test_blockable_takes_public_addresses_and_ranges(value):
    assert lists.blockable(value) == net(value)


def test_blockable_drops_host_bits():
    assert lists.blockable(" 11.0.0.7/24 ") == net("11.0.0.0/24")


@pytest.mark.parametrize(
    ("value", "why"),
    [
        ("nonsense", "not an IP"),
        ("11.0.0.0/7", "too wide"),
        ("2a01::/11", "too wide"),
        ("192.168.0.10", "not a public"),
        ("10.0.0.0/8", "not a public"),
        ("127.0.0.1", "not a public"),
        ("203.0.113.5", "not a public"),  # documentation range
    ],
)
def test_blockable_refuses_what_a_list_cant_take(value, why):
    with pytest.raises(ValueError, match=why):
        lists.blockable(value)


def test_label_drops_the_prefix_of_a_single_address():
    assert lists.label(net("11.0.0.1/32")) == "11.0.0.1"
    assert lists.label(net("2a01:4f8::1/128")) == "2a01:4f8::1"
    assert lists.label(net("11.0.0.0/24")) == "11.0.0.0/24"


def test_the_allowlist_wins():
    entries = [e("11.0.0.1"), e("11.0.1.0/30", "manual"), e("12.0.0.1"), e("2a01:4f8::1")]
    allow = [net("11.0.0.0/24"), net("11.0.1.2/32"), net("2a01:4f8::/32")]
    out = lists.subtract(entries, allow)
    # 11.0.0.1 is inside an allowed network; the /30 is split around 11.0.1.2.
    assert [str(x.network) for x in out] == ["11.0.1.0/31", "11.0.1.3/32", "12.0.0.1/32"]
    assert {x.source for x in out if x.network.subnet_of(net("11.0.1.0/30"))} == {"manual"}


def test_overlaps():
    assert lists.overlaps(net("11.0.0.0/24"), [net("11.0.0.5/32")])
    assert lists.overlaps(net("11.0.0.5/32"), [net("11.0.0.0/16")])
    assert not lists.overlaps(net("11.0.0.5/32"), [net("2a01::/16"), net("12.0.0.0/8")])


def item(n: str, ours: bool = True, id_: str | None = None) -> cfsync.Item:
    return cfsync.Item(id_ or n, net(n), ours)


def test_plan_adds_and_removes_only_its_own_items():
    desired = [e("11.0.0.1"), e("11.0.0.2"), e("11.0.0.3")]
    items = [
        item("11.0.0.1"),
        item("11.0.0.9"),
        item("11.0.0.3", ours=False),
        item("13.0.0.1", ours=False),
    ]
    p = cfsync.plan(desired, items, limit=100)
    assert [str(x.network) for x in p.add] == ["11.0.0.2/32"]
    assert [i.id for i in p.remove] == ["11.0.0.9"]  # ours, no longer wanted
    assert p.kept == 2 and p.dropped == 0  # .1 (ours) and .3 (added by hand) are there


def test_plan_cuts_to_the_limit_keeping_manual_entries():
    desired = [e("11.0.0.1"), e("11.0.0.2"), e("11.0.0.3", "manual")]
    p = cfsync.plan(desired, [item("13.0.0.1", ours=False), item("11.0.0.1")], limit=3)
    # Room for 2 besides the foreign item: the manual one first, then the first auto one.
    assert [str(x.network) for x in p.add] == ["11.0.0.3/32"]
    assert p.remove == [] and p.dropped == 1


def test_comment_is_tagged_and_short():
    c = cfsync.comment(Entry(net("11.0.0.1/32"), "auto", "x" * 500))
    assert c.startswith("traffic_cop auto: ") and len(c) == 200


ACCOUNT, LIST = "acct", "list1"
BASE = f"{API}/accounts/{ACCOUNT}/rules/lists"


def ok(result, **extra):
    return httpx.Response(200, json={"success": True, "errors": [], "result": result, **extra})


class FakeList:
    """A Cloudflare IP list: two pages of items, and bulk operations that finish after one
    status check."""

    def __init__(self, items: list[dict], kind: str = "ip") -> None:
        self.items = items
        self.kind = kind
        self.posted: list[list[dict]] = []
        self.deleted: list[list[str]] = []
        self.ops: dict[str, int] = {}
        self.fail = False
        self.instant = False  # operations complete on the first status check

    def mock(self) -> None:
        respx.get(f"{BASE}/{LIST}").mock(
            return_value=ok({"id": LIST, "name": "traffic_cop_block", "kind": self.kind})
        )
        respx.get(f"{BASE}/{LIST}/items").mock(side_effect=self.page)
        respx.post(f"{BASE}/{LIST}/items").mock(side_effect=self.post)
        respx.delete(f"{BASE}/{LIST}/items").mock(side_effect=self.delete)
        respx.get(url__regex=rf"{BASE}/bulk_operations/(?P<op>\w+)").mock(side_effect=self.op)

    def page(self, request: httpx.Request) -> httpx.Response:
        start = int(request.url.params.get("cursor") or 0)
        rows = self.items[start : start + 2]
        after = str(start + 2) if start + 2 < len(self.items) else None
        info = {"cursors": {"after": after}} if after else {"cursors": {}}
        return ok(rows, result_info=info)

    def _op(self) -> httpx.Response:
        op = f"op{len(self.ops)}"
        self.ops[op] = 0
        return ok({"operation_id": op})

    def post(self, request: httpx.Request) -> httpx.Response:
        self.posted.append(json.loads(request.content))
        return self._op()

    def delete(self, request: httpx.Request) -> httpx.Response:
        self.deleted.append([i["id"] for i in json.loads(request.content)["items"]])
        return self._op()

    def op(self, _: httpx.Request, op: str) -> httpx.Response:
        self.ops[op] += 1
        if self.fail:
            return ok({"id": op, "status": "failed", "error": "list is full"})
        done = self.instant or self.ops[op] > 1
        return ok({"id": op, "status": "completed" if done else "running"})


def run_sync(desired, limit=100):
    async def go():
        async with Cloudflare("t", sleep=no_sleep) as cf:
            return await cfsync.sync(cfsync.ListSync(cf, ACCOUNT, LIST), desired, limit)

    return asyncio.run(go())


@respx.mock
def test_sync_reads_every_page_and_applies_the_plan():
    fake = FakeList(
        [
            {"id": "a", "ip": "11.0.0.1", "comment": "traffic_cop auto: x"},
            {"id": "b", "ip": "11.0.0.9", "comment": "traffic_cop auto: y"},
            {"id": "c", "ip": "13.0.0.0/24", "comment": "my office"},
            {"id": "d", "hostname": {"url_hostname": "x"}},  # not an IP item: ignored
        ]
    )
    fake.mock()
    info, p = run_sync([e("11.0.0.1"), e("11.0.0.2", "manual")])
    assert info["name"] == "traffic_cop_block"
    assert fake.deleted == [["b"]]
    assert fake.posted == [[{"ip": "11.0.0.2", "comment": "traffic_cop manual: why"}]]
    assert all(n == 2 for n in fake.ops.values())  # each waited for until completed
    assert p.kept == 1


@respx.mock
def test_sync_does_nothing_when_in_step():
    fake = FakeList([{"id": "a", "ip": "11.0.0.1", "comment": "traffic_cop auto: x"}])
    fake.mock()
    run_sync([e("11.0.0.1")])
    assert fake.posted == [] and fake.deleted == []


@respx.mock
def test_sync_refuses_a_list_that_isnt_an_ip_list():
    FakeList([], kind="hostname").mock()
    with pytest.raises(CloudflareError, match="not an IP list"):
        run_sync([e("11.0.0.1")])


@respx.mock
def test_sync_reports_a_failed_bulk_operation():
    fake = FakeList([])
    fake.fail = True
    fake.mock()
    with pytest.raises(CloudflareError, match="list is full"):
        run_sync([e("11.0.0.1")])


def test_the_feed_token_is_kept_out_of_the_access_log():
    record = logging.LogRecord(
        "uvicorn.access", logging.INFO, "", 0, '%s - "%s %s HTTP/%s" %d',
        ("1.2.3.4:5", "GET", "/feed/blocklist.txt?a=1&token=s3cret&b=2", "1.1", 200), None,
    )  # fmt: skip
    RedactToken().filter(record)
    assert "s3cret" not in record.getMessage()
    assert "token=***&b=2" in record.getMessage()
