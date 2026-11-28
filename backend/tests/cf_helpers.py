"""Shared helpers for tests against the Cloudflare fixtures (no network)."""

import json
from datetime import datetime
from pathlib import Path

import httpx

FIXTURES = Path(__file__).parent / "fixtures" / "cloudflare"


def fixture(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


async def no_sleep(_: float) -> None:
    return None


def _t(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def graphql_responder(
    requests_fixture: str = "graphql_requests.json",
    events_fixture: str = "graphql_firewall_events.json",
):
    """A respx side effect that answers both queries from fixtures, keeping only the rows
    inside the query's window, as Cloudflare would."""
    groups = fixture(requests_fixture)["data"]["viewer"]["zones"][0]["httpRequestsAdaptiveGroups"]
    events = fixture(events_fixture)["data"]["viewer"]["zones"][0]["firewallEventsAdaptive"]
    calls: list[dict] = []

    def respond(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        v = body["variables"]
        calls.append(body)
        since, until = _t(v["since"]), _t(v["until"])
        if "firewallEventsAdaptive" in body["query"]:
            field = "firewallEventsAdaptive"
            rows = [e for e in events if since <= _t(e["datetime"]) < until]
        else:
            field = "httpRequestsAdaptiveGroups"
            rows = [g for g in groups if since <= _t(g["dimensions"]["datetimeMinute"]) < until]
        data = {"viewer": {"zones": [{field: rows[: v["limit"]]}]}}
        return httpx.Response(200, json={"data": data, "errors": None})

    respond.calls = calls  # type: ignore[attr-defined]
    return respond
