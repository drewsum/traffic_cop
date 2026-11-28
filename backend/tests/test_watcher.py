"""The watcher's job loop."""

import asyncio

from tcop.config import get_settings
from tcop.watcher.main import Job, tick


def test_due_jobs_run_and_reschedule_and_failures_are_contained():
    calls: list[str] = []

    async def ok(_):
        calls.append("ok")

    async def boom(_):
        calls.append("boom")
        raise RuntimeError("nope")

    schedule = [Job("boom", 60, boom), Job("ok", 300, ok)]
    settings = get_settings()

    asyncio.run(tick(settings, schedule, now=1000))
    assert calls == ["boom", "ok"]  # a failing job doesn't stop the next one
    assert [j.next_at for j in schedule] == [1060, 1300]

    asyncio.run(tick(settings, schedule, now=1100))
    assert calls == ["boom", "ok", "boom"]  # only the job that's due
