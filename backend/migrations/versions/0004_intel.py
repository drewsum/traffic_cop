"""intel: threat feeds, IP intel (GeoIP and AbuseIPDB)

Revision ID: 0004
Revises: 0003
Create Date: 2026-11-28
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import CIDR, INET, JSONB

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _ts(name: str, nullable: bool = True) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable)


def upgrade() -> None:
    op.create_table(
        "feeds",
        sa.Column("name", sa.String(32), primary_key=True),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("urls", JSONB(), nullable=False),
        sa.Column("entries", sa.Integer(), nullable=False),
        _ts("attempted_at", nullable=False),
        _ts("ok_at"),
        sa.Column("error", sa.Text()),
    )
    op.create_table(
        "feed_entries",
        sa.Column("id", sa.BigInteger(), sa.Identity(), primary_key=True),
        sa.Column("feed", sa.String(32), nullable=False),
        sa.Column("network", CIDR(), nullable=False),
        sa.UniqueConstraint("feed", "network", name="uq_feed_entries"),
    )
    op.create_index(
        "ix_feed_entries_network",
        "feed_entries",
        ["network"],
        postgresql_using="gist",
        postgresql_ops={"network": "inet_ops"},
    )
    op.create_table(
        "ip_intel",
        sa.Column("ip", INET(), primary_key=True),
        sa.Column("country", sa.String(8)),
        sa.Column("asn", sa.Integer()),
        sa.Column("asn_org", sa.Text()),
        _ts("geo_at"),
        sa.Column("abuse_score", sa.SmallInteger()),
        sa.Column("abuse_reports", sa.Integer()),
        sa.Column("abuse_users", sa.Integer()),
        _ts("abuse_last_reported"),
        sa.Column("abuse_usage", sa.Text()),
        sa.Column("abuse_isp", sa.Text()),
        sa.Column("abuse_domain", sa.Text()),
        sa.Column("abuse_is_tor", sa.Boolean()),
        _ts("abuse_checked_at"),
    )
    # Requests whose IP hasn't had its network filled in yet: what GeoIP enrichment visits.
    op.create_index(
        "ix_requests_no_asn", "requests", ["ip"], postgresql_where=sa.text("asn IS NULL")
    )


def downgrade() -> None:
    op.drop_index("ix_requests_no_asn", table_name="requests")
    op.drop_table("ip_intel")
    op.drop_table("feed_entries")
    op.drop_table("feeds")
