"""Takedown reporting: per-account policy and report log

Revision ID: c5e8a1d4f2b6
Revises: b81f4c2e9d03
Create Date: 2026-12-09
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

_JSON = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")

revision = "c5e8a1d4f2b6"
down_revision = "b81f4c2e9d03"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "takedown_policies",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("account_id", sa.Uuid(), sa.ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False,
                  unique=True),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("confidence_threshold", sa.String(), nullable=False, server_default="high"),
        sa.Column("reporters", _JSON, nullable=False),
        sa.Column("updated_by", sa.String(), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "takedown_reports",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("account_id", sa.Uuid(), sa.ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False),
        sa.Column("case_id", sa.Uuid(), sa.ForeignKey("cases.id", ondelete="SET NULL"), nullable=True),
        sa.Column("indicator", sa.String(), nullable=False),
        sa.Column("indicator_kind", sa.String(), nullable=False, server_default="url"),
        sa.Column("domain", sa.String(), nullable=True),
        sa.Column("basis", _JSON, nullable=False),
        sa.Column("status", sa.String(), nullable=False),
        sa.Column("targets", _JSON, nullable=False),
        sa.Column("evidence_ref", _JSON, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("not_before", sa.DateTime(timezone=True), nullable=False),
        sa.Column("processed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("submitted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cancelled_by", sa.String(), nullable=True),
    )
    op.create_index("ix_takedown_reports_indicator", "takedown_reports", ["indicator"])
    op.create_index("ix_takedown_reports_domain", "takedown_reports", ["domain"])
    op.create_index("ix_takedown_reports_account_case", "takedown_reports", ["account_id", "case_id"])
    op.create_index("ix_takedown_reports_status_due", "takedown_reports", ["status", "not_before"])


def downgrade() -> None:
    op.drop_index("ix_takedown_reports_status_due", table_name="takedown_reports")
    op.drop_index("ix_takedown_reports_account_case", table_name="takedown_reports")
    op.drop_index("ix_takedown_reports_domain", table_name="takedown_reports")
    op.drop_index("ix_takedown_reports_indicator", table_name="takedown_reports")
    op.drop_table("takedown_reports")
    op.drop_table("takedown_policies")
