"""`tcop sensor`: the optional LAN traffic sensor (docs/lan-traffic.md).

It is the one privileged container (host networking and CAP_NET_ADMIN, which reading
conntrack events takes), so it does only this: follow ``conntrack -E``, count flows per
minute, and every minute POST them to the API with TCOP_SENSOR_TOKEN. It has no database
access and no other secrets. If the API can't be reached, flows wait in memory (up to a
limit) and go with the next report.
"""

import asyncio
import json
import logging
import time
from datetime import UTC, datetime
from pathlib import Path

import httpx

from tcop import __version__
from tcop.config import Settings
from tcop.sensor.conntrack import (
    Addresses,
    Aggregator,
    accounting,
    parse_event,
    parse_ip_addr,
    parse_subnets,
)

log = logging.getLogger(__name__)

REPORT_SECONDS = 60
ADDRESS_SECONDS = 300
ACCT_FILE = Path("/proc/sys/net/netfilter/nf_conntrack_acct")
HEARTBEAT = Path("/tmp/tcop-sensor-heartbeat")
# conntrack's netlink receive buffer: a burst bigger than this is lost (ENOBUFS).
BUFFER_BYTES = 8 * 1024 * 1024
CONNTRACK = ["conntrack", "-E", "-e", "NEW,DESTROY", "-b", str(BUFFER_BYTES)]


async def _run(*argv: str) -> str:
    proc = await asyncio.create_subprocess_exec(
        *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    out, err = await proc.communicate()
    if proc.returncode:
        raise RuntimeError(f"{argv[0]} failed: {err.decode(errors='replace').strip()}")
    return out.decode()


async def addresses(lan) -> Addresses:
    return parse_ip_addr(json.loads(await _run("ip", "-json", "addr")), lan)


def read_accounting() -> bool | None:
    try:
        return accounting(ACCT_FILE.read_text())
    except OSError:
        return None


class Sensor:
    def __init__(self, settings: Settings) -> None:
        token = settings.require("sensor_token")
        self.lan = parse_subnets(settings.sensor_subnets)
        self.url = settings.sensor_api_url.rstrip("/") + "/sensor/report"
        self.headers = {"Authorization": f"Bearer {token.get_secret_value()}"}
        self.agg = Aggregator(outbound=settings.sensor_outbound)
        self.addrs = Addresses(lan=self.lan)
        self.started_at = datetime.now(UTC)
        self.error: str | None = None  # conntrack's, if it stopped

    async def follow(self) -> None:
        """Read conntrack events forever, restarting conntrack if it exits."""
        while True:
            proc = await asyncio.create_subprocess_exec(
                *CONNTRACK, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            assert proc.stdout is not None and proc.stderr is not None
            log.info("following conntrack events")
            async for raw in proc.stdout:
                event = parse_event(raw.decode(errors="replace"))
                if event is not None:
                    self.agg.add(event, self.addrs, datetime.now(UTC))
            err = (await proc.stderr.read()).decode(errors="replace").strip()
            code = await proc.wait()
            self.error = f"conntrack exited ({code}): {err[-300:] or 'no message'}"
            log.warning("%s; restarting in 10 s", self.error)
            await asyncio.sleep(10)

    async def refresh_addresses(self) -> None:
        while True:
            try:
                self.addrs = await addresses(self.lan)
            except Exception as exc:
                log.warning("couldn't read the host's addresses: %s", exc)
            await asyncio.sleep(ADDRESS_SECONDS)

    def report(self, flows: list[dict]) -> dict:
        return {
            "version": __version__,
            "started_at": self.started_at.isoformat(),
            "accounting": read_accounting(),
            "events": self.agg.events,
            "kept": self.agg.kept,
            "dropped": self.agg.dropped,
            "error": self.error,
            "nas_addresses": sorted(str(a) for a in self.addrs.nas),
            "container_networks": sorted(str(n) for n in self.addrs.containers),
            "flows": flows,
        }

    async def send_reports(self) -> None:
        async with httpx.AsyncClient(timeout=30) as client:
            while True:
                await asyncio.sleep(REPORT_SECONDS)
                flows = self.agg.take()
                try:
                    r = await client.post(self.url, json=self.report(flows), headers=self.headers)
                    r.raise_for_status()
                    HEARTBEAT.touch()
                except httpx.HTTPError as exc:
                    log.warning(
                        "report to %s failed (%s); keeping %d flows", self.url, exc, len(flows)
                    )
                    self.agg.put_back(flows)


async def run(settings: Settings) -> None:
    sensor = Sensor(settings)
    sensor.addrs = await addresses(sensor.lan)
    log.info(
        "sensor %s: NAS addresses %s, container networks %s, LAN %s, outbound %s",
        __version__,
        sorted(map(str, sensor.addrs.nas)),
        sorted(map(str, sensor.addrs.containers)),
        [str(n) for n in sensor.lan],
        "on" if settings.sensor_outbound else "off",
    )
    if read_accounting() is False:
        log.warning(
            "net.netfilter.nf_conntrack_acct is 0: connections are counted, bytes aren't "
            "(docs/lan-traffic.md)"
        )
    HEARTBEAT.touch()
    started = time.monotonic()
    try:
        await asyncio.gather(sensor.follow(), sensor.refresh_addresses(), sensor.send_reports())
    finally:
        log.info("sensor stopped after %.0f s", time.monotonic() - started)
