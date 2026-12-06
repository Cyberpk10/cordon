"""D7: campaign clawback + retro-hunt (campaign_indicators, d7_sweeps, sweep_id, campaign cap)

Revision ID: f3c9d1b7a425
Revises: e8b4f2a6c013
Create Date: 2026-12-06
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

_JSON = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")

revision = "f3c9d1b7a425"
down_revision = "e8b4f2a6c013"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "campaign_indicators",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("account_id", sa.Uuid(), sa.ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False),
        sa.Column("kind", sa.String(), nullable=False),
        sa.Column("value", sa.String(), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("first_case_id", sa.Uuid(), sa.ForeignKey("cases.id", ondelete="SET NULL"), nullable=True),
        sa.Column("case_count", sa.Integer(), nullable=False, server_default="1"),
        sa.UniqueConstraint("account_id", "kind", "value", name="uq_campaign_indicators_account_kind_value"),
    )
    op.create_index("ix_campaign_indicators_account_first_seen", "campaign_indicators",
                    ["account_id", "first_seen_at"])

    op.create_table(
        "d7_sweeps",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("account_id", sa.Uuid(), sa.ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False),
        sa.Column("kind", sa.String(), nullable=False),
        sa.Column("seed_case_id", sa.Uuid(), sa.ForeignKey("cases.id", ondelete="SET NULL"), nullable=True),
        sa.Column("seed_action_id", sa.Uuid(), nullable=True),
        sa.Column("predicates", _JSON, nullable=False),
        sa.Column("budget", sa.Integer(), nullable=False),
        sa.Column("lookback_days", sa.Integer(), nullable=True),
        sa.Column("status", sa.String(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("moved_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("withheld_count", sa.Integer(), nullable=False, server_default="0"),
    )
    op.create_index("ix_d7_sweeps_account_created", "d7_sweeps", ["account_id", "created_at"])

    op.add_column("mailbox_actions", sa.Column("sweep_id", sa.Uuid(), nullable=True))
    op.create_index("ix_mailbox_actions_sweep", "mailbox_actions", ["sweep_id"])
    op.add_column("mailbox_remediation_policies",
                  sa.Column("max_campaign_moves_per_hour", sa.Integer(), nullable=False, server_default="10"))
    op.add_column("mailbox_remediation_policies",
                  sa.Column("last_retrohunt_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("mailbox_remediation_policies", "last_retrohunt_at")
    op.drop_column("mailbox_remediation_policies", "max_campaign_moves_per_hour")
    op.drop_index("ix_mailbox_actions_sweep", table_name="mailbox_actions")
    op.drop_column("mailbox_actions", "sweep_id")
    op.drop_index("ix_d7_sweeps_account_created", table_name="d7_sweeps")
    op.drop_table("d7_sweeps")
    op.drop_index("ix_campaign_indicators_account_first_seen", table_name="campaign_indicators")
    op.drop_table("campaign_indicators")
