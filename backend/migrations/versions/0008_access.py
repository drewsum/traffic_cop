"""Cloudflare Access protection and admin UIs per hostname

Revision ID: 0008
Revises: 0007
Create Date: 2026-11-28
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0008"
down_revision: str | None = "0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("hostnames", sa.Column("access", sa.String(16)))
    op.add_column("hostnames", sa.Column("access_app", sa.Text()))
    op.add_column("hostnames", sa.Column("admin_ui", sa.Text()))


def downgrade() -> None:
    op.drop_column("hostnames", "admin_ui")
    op.drop_column("hostnames", "access_app")
    op.drop_column("hostnames", "access")
