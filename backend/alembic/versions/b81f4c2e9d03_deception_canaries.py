"""Deception layer: canaries and canary trips

Revision ID: b81f4c2e9d03
Revises: a6d2e9c4b718
Create Date: 2026-12-08
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

_JSON = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")

revision = "b81f4c2e9d03"
down_revision = "a6d2e9c4b718"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "canaries",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("account_id", sa.Uuid(), sa.ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False),
        sa.Column("type", sa.String(), nullable=False),
        sa.Column("label", sa.String(), nullable=False),
        sa.Column("token", sa.String(), nullable=False, unique=True),
        sa.Column("value", sa.String(), nullable=True),
        sa.Column("planted_at", sa.String(), nullable=True),
        sa.Column("created_by", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("retired_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_trip_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("trip_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("metadata", _JSON, nullable=True),
    )
    op.create_index("ix_canaries_account_type", "canaries", ["account_id", "type"])
    op.create_table(
        "canary_trips",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("canary_id", sa.Uuid(), sa.ForeignKey("canaries.id", ondelete="CASCADE"), nullable=False),
        sa.Column("account_id", sa.Uuid(), sa.ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source", sa.String(), nullable=False),
        sa.Column("ip", sa.String(), nullable=True),
        sa.Column("forwarded_for", sa.String(), nullable=True),
        sa.Column("user_agent", sa.String(), nullable=True),
        sa.Column("referer", sa.String(), nullable=True),
        sa.Column("automated", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("case_id", sa.Uuid(), sa.ForeignKey("cases.id", ondelete="SET NULL"), nullable=True),
        sa.Column("detail", _JSON, nullable=True),
    )
    op.create_index("ix_canary_trips_canary_at", "canary_trips", ["canary_id", "at"])


def downgrade() -> None:
    op.drop_index("ix_canary_trips_canary_at", table_name="canary_trips")
    op.drop_table("canary_trips")
    op.drop_index("ix_canaries_account_type", table_name="canaries")
    op.drop_table("canaries")
