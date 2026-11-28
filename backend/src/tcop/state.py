"""Small key/value state the watcher keeps between runs (``app_state``)."""

from datetime import UTC, datetime

from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from tcop.db.models import AppState


def get(session: Session, name: str) -> dict | None:
    row = session.get(AppState, name)
    return row.value if row else None


def put(session: Session, name: str, value: dict) -> None:
    now = datetime.now(UTC)
    stmt = insert(AppState).values(name=name, value=value, updated_at=now)
    session.execute(
        stmt.on_conflict_do_update(
            index_elements=["name"], set_={"value": stmt.excluded.value, "updated_at": now}
        )
    )
