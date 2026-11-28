"""traffic: requests, security events and sync cursors

Revision ID: 0002
Revises: 0001
Create Date: 2026-11-28
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import INET, UUID

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "requests",
        sa.Column("id", sa.BigInteger(), sa.Identity(), primary_key=True),
        sa.Column("zone_id", sa.String(32), nullable=False),
        sa.Column("minute", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ip", INET(), nullable=False),
        sa.Column("country", sa.String(8)),
        sa.Column("asn", sa.Integer()),
        sa.Column("asn_org", sa.Text()),
        sa.Column("host", sa.Text(), nullable=False),
        sa.Column("path", sa.Text(), nullable=False),
        sa.Column("method", sa.String(16), nullable=False),
        sa.Column("status", sa.SmallInteger(), nullable=False),
        sa.Column("ua", sa.Text(), nullable=False),
        sa.Column("count", sa.Integer(), nullable=False),
        sa.Column("bytes_out", sa.BigInteger(), nullable=False),
        sa.Column("bytes_in", sa.BigInteger(), nullable=False),
        sa.Column("sample_interval", sa.Float(), nullable=False),
        sa.Column("key", UUID(), nullable=False),
        sa.UniqueConstraint("zone_id", "minute", "key", name="uq_requests_bucket"),
    )
    op.create_index("ix_requests_minute", "requests", ["minute"])
    op.create_index("ix_requests_ip_minute", "requests", ["ip", "minute"])
    op.create_index("ix_requests_host_minute", "requests", ["host", "minute"])

    op.create_table(
        "security_events",
        sa.Column("id", sa.BigInteger(), sa.Identity(), primary_key=True),
        sa.Column("zone_id", sa.String(32), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ray_id", sa.String(32), nullable=False, unique=True),
        sa.Column("ip", INET(), nullable=False),
        sa.Column("country", sa.String(8)),
        sa.Column("host", sa.Text(), nullable=False),
        sa.Column("path", sa.Text(), nullable=False),
        sa.Column("method", sa.String(16), nullable=False),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column("source", sa.String(32), nullable=False),
        sa.Column("rule_id", sa.String(64)),
        sa.Column("ua", sa.Text(), nullable=False),
    )
    op.create_index("ix_security_events_at", "security_events", ["at"])
    op.create_index("ix_security_events_ip_at", "security_events", ["ip", "at"])

    op.create_table(
        "sync_cursor",
        sa.Column("zone_id", sa.String(32), primary_key=True),
        sa.Column("dataset", sa.String(32), primary_key=True),
        sa.Column("synced_until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("sync_cursor")
    op.drop_table("security_events")
    op.drop_table("requests")
