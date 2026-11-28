"""`tcop watcher`: the one long-running worker.

It runs every periodic job (traffic ingest, exposure inventory, threat feeds, detection,
retention, notifications) on its own interval, and touches a heartbeat file each tick so the
container healthcheck can tell it's alive. One job failing never stops the others.
"""

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path

from tcop.config import Settings

log = logging.getLogger(__name__)


@dataclass
class Job:
    name: str
    interval: float  # seconds between runs
    run: Callable[[Settings], Awaitable[None]]
    next_at: float = 0.0  # monotonic time it's next due; 0 runs it on the first tick


def jobs(settings: Settings) -> list[Job]:
    """Every periodic job, run in this order when several are due."""
    from tcop import notify, retention
    from tcop.blocklist import jobs as blocklist
    from tcop.detect import jobs as detect
    from tcop.exposure import jobs as exposure
    from tcop.ingest import sync
    from tcop.intel import jobs as intel
    from tcop.lan import jobs as lan

    return [
        Job("cloudflare", settings.poll_seconds, sync.run),
        Job("geoip", intel.GEOIP_SECONDS, intel.run_geoip),
        # Right after ingest (and GeoIP), on the same interval.
        Job("detect", settings.poll_seconds, detect.run),
        Job("blocklist", settings.poll_seconds, blocklist.run),
        Job("inventory", exposure.INVENTORY_SECONDS, exposure.run_inventory),
        Job("wan", exposure.WAN_SECONDS, exposure.run_wan),
        Job("lan_scan", exposure.LAN_SCAN_SECONDS, exposure.run_lan_scan),
        Job("cloudflared", exposure.CLOUDFLARED_SECONDS, exposure.run_cloudflared),
        Job("sensor", lan.SENSOR_SECONDS, lan.run_sensor),
        Job("feeds", intel.FEEDS_SECONDS, intel.run_feeds),
        Job("abuseipdb", intel.ABUSEIPDB_SECONDS, intel.run_abuseipdb),
        Job("retention", 86400, retention.run),
        Job("notify", notify.NOTIFY_SECONDS, notify.run),
    ]


async def tick(settings: Settings, schedule: list[Job], now: float) -> None:
    """Run each due job once, in order, and schedule its next run."""
    for job in schedule:
        if now < job.next_at:
            continue
        job.next_at = now + job.interval
        try:
            await job.run(settings)
        except Exception:
            log.exception("job %s failed", job.name)


async def run(settings: Settings) -> None:
    heartbeat = Path(settings.watcher_heartbeat_file)
    schedule = jobs(settings)
    log.info("watcher started with %d jobs: %s", len(schedule), [j.name for j in schedule])
    while True:
        heartbeat.touch()
        await tick(settings, schedule, time.monotonic())
        await asyncio.sleep(settings.watcher_tick_seconds)
