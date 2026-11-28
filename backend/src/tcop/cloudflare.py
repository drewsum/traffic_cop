"""Cloudflare API client: the REST API (zones, tunnels, lists) and the GraphQL Analytics API.

One rate limiter covers every call. Cloudflare allows 300 GraphQL queries per 5 minutes (and
1,200 REST calls), so staying under 250 per 5 minutes in total leaves room for anything else
using the same token. HTTP 429 and server errors are retried with backoff; a rejected token is
not (it won't fix itself), and neither is a GraphQL error.
"""

import asyncio
import logging
import time
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

import httpx

log = logging.getLogger(__name__)

API = "https://api.cloudflare.com/client/v4"
# Cloudflare error codes that mean the token is missing, wrong, expired or lacks permission.
AUTH_ERROR_CODES = {6003, 6111, 9106, 9109, 10000, 10001}


class CloudflareError(RuntimeError):
    """A call failed: network trouble, a server error, or an error answer."""


class AuthError(CloudflareError):
    """The token was rejected or lacks a permission."""


class RateLimitedError(CloudflareError):
    """Still rate limited after retrying."""


class QueryError(CloudflareError):
    """A GraphQL query came back with errors (a field the plan lacks, a bad filter, ...)."""


class RateLimiter:
    """At most ``limit`` calls in any ``window`` seconds (a sliding window)."""

    def __init__(
        self,
        limit: int = 250,
        window: float = 300.0,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self.limit, self.window = limit, window
        self._clock, self._sleep = clock, sleep
        self._calls: deque[float] = deque()

    async def acquire(self) -> None:
        while True:
            now = self._clock()
            while self._calls and self._calls[0] <= now - self.window:
                self._calls.popleft()
            if len(self._calls) < self.limit:
                self._calls.append(now)
                return
            await self._sleep(self._calls[0] + self.window - now)


@dataclass(frozen=True)
class Zone:
    id: str
    name: str
    plan: str


def _messages(body: Any) -> str:
    if not isinstance(body, dict):
        return ""
    errors = body.get("errors") or []
    return "; ".join(
        f"{e.get('code', '')} {e.get('message', '')}".strip() for e in errors if isinstance(e, dict)
    )


class Cloudflare:
    def __init__(
        self,
        token: str,
        *,
        limiter: RateLimiter | None = None,
        retries: int = 3,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        timeout: float = 30.0,
    ) -> None:
        self._http = httpx.AsyncClient(
            base_url=API,
            headers={"Authorization": f"Bearer {token}"},
            timeout=timeout,
        )
        self._limiter = limiter or RateLimiter(sleep=sleep)
        self._retries = retries
        self._sleep = sleep

    async def __aenter__(self) -> "Cloudflare":
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._http.aclose()

    async def _request(self, method: str, path: str, **kwargs: Any) -> dict:
        for attempt in range(self._retries + 1):
            last = attempt == self._retries
            await self._limiter.acquire()
            try:
                res = await self._http.request(method, path, **kwargs)
            except httpx.HTTPError as exc:
                if last:
                    raise CloudflareError(f"can't reach Cloudflare: {exc}") from exc
                await self._sleep(2.0**attempt)
                continue
            if res.status_code == 429:
                if last:
                    raise RateLimitedError("Cloudflare is rate limiting this token")
                retry_after = res.headers.get("retry-after", "")
                wait = float(retry_after) if retry_after.isdigit() else 5.0 * 2**attempt
                log.warning("rate limited by Cloudflare; waiting %.0f s", wait)
                await self._sleep(min(wait, 300.0))
                continue
            if res.status_code >= 500:
                if last:
                    raise CloudflareError(f"Cloudflare answered {res.status_code}")
                await self._sleep(2.0**attempt)
                continue
            try:
                body = res.json()
            except ValueError as exc:
                raise CloudflareError(f"Cloudflare answered {res.status_code}, not JSON") from exc
            codes = {e.get("code") for e in body.get("errors") or [] if isinstance(e, dict)}
            if res.status_code in (401, 403) or codes & AUTH_ERROR_CODES:
                raise AuthError(f"Cloudflare rejected the API token: {_messages(body)}")
            if res.status_code >= 400:
                raise CloudflareError(f"Cloudflare answered {res.status_code}: {_messages(body)}")
            return body
        raise AssertionError("unreachable")

    async def rest(self, path: str, params: dict[str, Any] | None = None) -> list[dict]:
        """Every result of a REST list call, following its pages."""
        out: list[dict] = []
        page = 1
        while True:
            body = await self._request(
                "GET", path, params={"per_page": 100, **(params or {}), "page": page}
            )
            if not body.get("success", False):
                raise CloudflareError(f"GET {path} failed: {_messages(body)}")
            result = body.get("result") or []
            if not isinstance(result, list):
                return [result]
            out.extend(result)
            info = body.get("result_info") or {}
            if page >= int(info.get("total_pages") or 1) or not result:
                return out
            page += 1

    async def rest_one(self, path: str) -> dict:
        """The result of a REST call that returns one object."""
        body = await self._request("GET", path)
        if not body.get("success", False):
            raise CloudflareError(f"GET {path} failed: {_messages(body)}")
        return body.get("result") or {}

    async def send(self, method: str, path: str, **kwargs: Any) -> dict:
        """The whole answer to a REST call that changes something (or pages by cursor)."""
        body = await self._request(method, path, **kwargs)
        if not body.get("success", False):
            raise CloudflareError(f"{method} {path} failed: {_messages(body)}")
        return body

    async def graphql(self, query: str, variables: dict[str, Any]) -> dict:
        body = await self._request(
            "POST", "/graphql", json={"query": query, "variables": variables}
        )
        errors = body.get("errors") or []
        if errors:
            text = "; ".join(str(e.get("message", e)) for e in errors if isinstance(e, dict))
            codes = {(e.get("extensions") or {}).get("code") for e in errors if isinstance(e, dict)}
            if "ratelimit" in codes or "rate limit" in text.lower():
                raise RateLimitedError(f"GraphQL rate limit: {text}")
            raise QueryError(text or "GraphQL query failed")
        return body.get("data") or {}

    async def zones(self, ids: list[str] | None = None) -> list[Zone]:
        """The zones the token can see, or just ``ids`` among them."""
        found = [
            Zone(z["id"], z["name"], (z.get("plan") or {}).get("name", ""))
            for z in await self.rest("/zones")
        ]
        if ids:
            wanted = set(ids)
            missing = wanted - {z.id for z in found}
            if missing:
                log.warning("zones not visible to the token: %s", ", ".join(sorted(missing)))
            found = [z for z in found if z.id in wanted]
        return found
