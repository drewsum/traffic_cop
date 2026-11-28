"""Storing the sensor's reports: flows into ``lan_flows`` (added to what's there for the
same minute), the clients seen into ``lan_devices``, and the report itself into state
``sensor`` for the health check."""

from datetime import datetime

from sqlalchemy import func
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from tcop import state
from tcop.db.models import LanDevice, LanFlow

STATE = "sensor"
INSERT_BATCH = 2000


def merge(flows: list[dict]) -> list[dict]:
    """Rows with the same key summed (one INSERT can't update a row twice)."""
    out: dict[tuple, dict] = {}
    for f in flows:
        key = (f["minute"], f["direction"], f["peer"], f["port"], f["proto"])
        row = out.get(key)
        if row is None:
            out[key] = dict(f)
            continue
        row["connections"] += f["connections"]
        if f["bytes"] is not None:
            row["bytes"] = (row["bytes"] or 0) + f["bytes"]
    return list(out.values())


def store_flows(session: Session, flows: list[dict]) -> int:
    rows = merge(flows)
    for i in range(0, len(rows), INSERT_BATCH):
        stmt = insert(LanFlow).values(rows[i : i + INSERT_BATCH])
        session.execute(
            stmt.on_conflict_do_update(
                constraint="uq_lan_flows",
                set_={
                    "connections": LanFlow.connections + stmt.excluded.connections,
                    # NULL (no accounting) only while neither side has a count.
                    "bytes": func.coalesce(
                        LanFlow.bytes + stmt.excluded.bytes, LanFlow.bytes, stmt.excluded.bytes
                    ),
                },
            )
        )
    seen: dict[str, list[datetime]] = {}
    for r in rows:
        if r["direction"] == "in":
            span = seen.setdefault(r["peer"], [r["minute"], r["minute"]])
            span[0], span[1] = min(span[0], r["minute"]), max(span[1], r["minute"])
    devices = [{"ip": ip, "first_seen": a, "last_seen": b} for ip, (a, b) in sorted(seen.items())]
    for i in range(0, len(devices), INSERT_BATCH):
        stmt = insert(LanDevice).values(devices[i : i + INSERT_BATCH])
        session.execute(
            stmt.on_conflict_do_update(
                index_elements=["ip"],
                set_={
                    "first_seen": func.least(LanDevice.first_seen, stmt.excluded.first_seen),
                    "last_seen": func.greatest(LanDevice.last_seen, stmt.excluded.last_seen),
                },
            )
        )
    return len(rows)


def store_report(session: Session, report: dict, now: datetime) -> int:
    """One report from the sensor, in the caller's transaction. Returns the rows stored."""
    stored = store_flows(session, report.pop("flows"))
    previous = state.get(session, STATE) or {}
    state.put(
        session,
        STATE,
        {
            **report,
            "last_report": now.isoformat(),
            "first_report": previous.get("first_report") or now.isoformat(),
            "stored": stored,
        },
    )
    return stored
