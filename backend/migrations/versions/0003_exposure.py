"""exposure: tunnels, hostnames, LAN and WAN ports, exposure events, app state

Revision ID: 0003
Revises: 0002
Create Date: 2026-11-28
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _ts(name: str, nullable: bool = False) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable)


def upgrade() -> None:
    op.create_table(
        "app_state",
        sa.Column("name", sa.String(64), primary_key=True),
        sa.Column("value", JSONB(), nullable=False),
        _ts("updated_at"),
    )
    op.create_table(
        "tunnels",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("connections", sa.Integer(), nullable=False),
        sa.Column("config_src", sa.String(16), nullable=False),
        _ts("first_seen"),
        _ts("last_seen"),
        sa.Column("active", sa.Boolean(), nullable=False),
    )
    op.create_table(
        "hostnames",
        sa.Column("id", sa.Integer(), sa.Identity(), primary_key=True),
        sa.Column("hostname", sa.Text(), nullable=False),
        sa.Column("path", sa.Text(), nullable=False),
        sa.Column("tunnel_id", sa.String(36)),
        sa.Column("service", sa.Text()),
        sa.Column("in_ingress", sa.Boolean(), nullable=False),
        sa.Column("in_dns", sa.Boolean(), nullable=False),
        sa.Column("dns_tunnel_id", sa.String(36)),
        sa.Column("container_name", sa.Text()),
        sa.Column("container_image", sa.Text()),
        sa.Column("container_status", sa.Text()),
        _ts("first_seen"),
        _ts("last_seen"),
        sa.Column("active", sa.Boolean(), nullable=False),
        sa.UniqueConstraint("hostname", "path", name="uq_hostnames"),
    )
    op.create_table(
        "lan_ports",
        sa.Column("id", sa.Integer(), sa.Identity(), primary_key=True),
        sa.Column("port", sa.Integer(), nullable=False),
        sa.Column("proto", sa.String(3), nullable=False),
        sa.Column("via_docker", sa.Boolean(), nullable=False),
        sa.Column("via_scan", sa.Boolean(), nullable=False),
        sa.Column("open", sa.Boolean(), nullable=False),
        sa.Column("container_name", sa.Text()),
        sa.Column("container_image", sa.Text()),
        _ts("first_seen"),
        _ts("last_seen"),
        sa.UniqueConstraint("port", "proto", name="uq_lan_ports"),
    )
    op.create_table(
        "wan_ports",
        sa.Column("port", sa.Integer(), primary_key=True, autoincrement=False),
        sa.Column("open", sa.Boolean(), nullable=False),
        _ts("first_seen"),
        _ts("last_seen"),
    )
    op.create_table(
        "exposure_events",
        sa.Column("id", sa.BigInteger(), sa.Identity(), primary_key=True),
        _ts("at"),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("subject", sa.Text(), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("details", JSONB()),
        _ts("alerted_at", nullable=True),
    )
    op.create_index("ix_exposure_events_at", "exposure_events", ["at"])


def downgrade() -> None:
    for table in ("exposure_events", "wan_ports", "lan_ports", "hostnames", "tunnels"):
        op.drop_table(table)
    op.drop_table("app_state")
