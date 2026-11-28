"""blocklist and allowlist

Revision ID: 0006
Revises: 0005
Create Date: 2026-11-28
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import CIDR

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _ts(name: str, nullable: bool = True) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable)


def upgrade() -> None:
    op.create_table(
        "blocklist",
        sa.Column("id", sa.BigInteger(), sa.Identity(), primary_key=True),
        sa.Column("network", CIDR(), nullable=False, unique=True),
        sa.Column("source", sa.String(8), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("finding_id", sa.BigInteger()),
        _ts("created_at", False),
        _ts("updated_at", False),
        _ts("expires_at"),
        _ts("removed_at"),
    )
    op.create_table(
        "allowlist",
        sa.Column("id", sa.BigInteger(), sa.Identity(), primary_key=True),
        sa.Column("network", CIDR(), nullable=False, unique=True),
        sa.Column("note", sa.Text(), server_default="", nullable=False),
        _ts("created_at", False),
    )


def downgrade() -> None:
    op.drop_table("allowlist")
    op.drop_table("blocklist")
