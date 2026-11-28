"""The Cloudflare API client, against recorded responses (respx; no network)."""

import asyncio

import httpx
import pytest
import respx
from cf_helpers import fixture, no_sleep

from tcop.cloudflare import (
    API,
    AuthError,
    Cloudflare,
    CloudflareError,
    QueryError,
    RateLimitedError,
    RateLimiter,
)


def call(fn, **kwargs):
    async def go():
        async with Cloudflare("test-token", sleep=no_sleep, **kwargs) as cf:
            return await fn(cf)

    return asyncio.run(go())


@respx.mock
def test_graphql_returns_data_and_sends_the_token():
    route = respx.post(f"{API}/graphql").respond(json=fixture("graphql_requests.json"))
    data = call(lambda cf: cf.graphql("query", {"zone": "z"}))
    groups = data["viewer"]["zones"][0]["httpRequestsAdaptiveGroups"]
    assert len(groups) == 40
    assert route.calls[0].request.headers["authorization"] == "Bearer test-token"


@respx.mock
def test_a_rejected_token_is_an_auth_error_and_not_retried():
    bad = fixture("graphql_bad_token.json")
    route = respx.post(f"{API}/graphql").respond(bad["status"], json=bad["body"])
    with pytest.raises(AuthError, match="Authentication failed"):
        call(lambda cf: cf.graphql("query", {}))
    assert route.call_count == 1


@respx.mock
def test_a_field_the_plan_lacks_is_a_query_error():
    respx.post(f"{API}/graphql").respond(json=fixture("graphql_error_authz.json"))
    with pytest.raises(QueryError, match="clientasn"):
        call(lambda cf: cf.graphql("query", {}))


@respx.mock
def test_429_is_retried_then_succeeds():
    route = respx.post(f"{API}/graphql").mock(
        side_effect=[
            httpx.Response(429, headers={"retry-after": "1"}),
            httpx.Response(200, json={"data": {"ok": True}}),
        ]
    )
    assert call(lambda cf: cf.graphql("query", {})) == {"ok": True}
    assert route.call_count == 2


@respx.mock
def test_endless_429_gives_up():
    route = respx.post(f"{API}/graphql").respond(429)
    with pytest.raises(RateLimitedError):
        call(lambda cf: cf.graphql("query", {}), retries=2)
    assert route.call_count == 3


@respx.mock
def test_network_errors_and_5xx_are_retried():
    route = respx.post(f"{API}/graphql").mock(
        side_effect=[
            httpx.ConnectError("boom"),
            httpx.Response(502),
            httpx.Response(200, json={"data": {"ok": 1}}),
        ]
    )
    assert call(lambda cf: cf.graphql("query", {})) == {"ok": 1}
    assert route.call_count == 3

    respx.post(f"{API}/graphql").respond(503)
    with pytest.raises(CloudflareError, match="503"):
        call(lambda cf: cf.graphql("query", {}), retries=1)


@respx.mock
def test_rest_follows_pages():
    def page(request: httpx.Request) -> httpx.Response:
        n = int(request.url.params["page"])
        return httpx.Response(
            200,
            json={
                "success": True,
                "result": [{"id": f"t{n}a"}, {"id": f"t{n}b"}],
                "result_info": {"page": n, "total_pages": 2},
            },
        )

    respx.get(f"{API}/accounts/acc/cfd_tunnel").mock(side_effect=page)
    rows = call(lambda cf: cf.rest("/accounts/acc/cfd_tunnel", {"is_deleted": "false"}))
    assert [r["id"] for r in rows] == ["t1a", "t1b", "t2a", "t2b"]


@respx.mock
def test_zones_are_listed_and_filtered():
    respx.get(f"{API}/zones").respond(json=fixture("zones.json"))
    zones = call(lambda cf: cf.zones())
    assert [(z.name, z.plan) for z in zones] == [("example.com", "Free Website")]
    assert call(lambda cf: cf.zones(["not-mine"])) == []


def test_rate_limiter_waits_for_the_oldest_call_to_leave_the_window():
    now = [0.0]
    slept: list[float] = []

    async def sleep(seconds: float) -> None:
        slept.append(seconds)
        now[0] += seconds

    limiter = RateLimiter(limit=2, window=10.0, clock=lambda: now[0], sleep=sleep)

    async def go():
        await limiter.acquire()
        now[0] = 3.0
        await limiter.acquire()
        await limiter.acquire()  # the window is full until t=10

    asyncio.run(go())
    assert slept == [7.0]
