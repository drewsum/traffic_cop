"""findings: IPs and hostnames that crossed the suspicious score

Revision ID: 0005
Revises: 0004
Create Date: 2026-11-28
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _ts(name: str, nullable: bool = True) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable)


def upgrade() -> None:
    op.create_table(
        "findings",
        sa.Column("id", sa.BigInteger(), sa.Identity(), primary_key=True),
        sa.Column("kind", sa.String(8), nullable=False),
        sa.Column("subject", sa.Text(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("verdict", sa.String(16), nullable=False),
        sa.Column("score", sa.Integer(), nullable=False),
        sa.Column("evidence", JSONB(), nullable=False),
        _ts("opened_at", False),
        _ts("acked_at"),
        _ts("alerted_at"),
        _ts("first_seen", False),
        _ts("last_seen", False),
        _ts("updated_at", False),
        sa.Column("reopened", sa.Integer(), server_default="0", nullable=False),
        sa.UniqueConstraint("kind", "subject", name="uq_findings_subject"),
    )
    op.create_index("ix_findings_status_last_seen", "findings", ["status", "last_seen"])


def downgrade() -> None:
    op.drop_table("findings")
