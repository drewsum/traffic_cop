"""LAN flows and devices from the conntrack sensor

Revision ID: 0009
Revises: 0008
Create Date: 2026-11-28
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0009"
down_revision: str | None = "0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TZ = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "lan_flows",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("minute", TZ, nullable=False),
        sa.Column("direction", sa.String(3), nullable=False),
        sa.Column("peer", postgresql.INET(), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False),
        sa.Column("proto", sa.String(3), nullable=False),
        sa.Column("connections", sa.Integer(), nullable=False),
        sa.Column("bytes", sa.BigInteger()),
        sa.UniqueConstraint("minute", "direction", "peer", "port", "proto", name="uq_lan_flows"),
    )
    op.create_index("ix_lan_flows_minute", "lan_flows", ["minute"])
    op.create_index("ix_lan_flows_peer_minute", "lan_flows", ["peer", "minute"])
    op.create_index("ix_lan_flows_port_minute", "lan_flows", ["port", "minute"])
    op.create_table(
        "lan_devices",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("ip", postgresql.INET(), nullable=False, unique=True),
        sa.Column("name", sa.Text()),
        sa.Column("name_checked_at", TZ),
        sa.Column("first_seen", TZ, nullable=False),
        sa.Column("last_seen", TZ, nullable=False),
    )


def downgrade() -> None:
    op.drop_table("lan_devices")
    op.drop_table("lan_flows")
