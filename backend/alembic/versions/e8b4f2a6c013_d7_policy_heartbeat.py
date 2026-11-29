"""D7: last_heartbeat_at on mailbox_remediation_policies

Revision ID: e8b4f2a6c013
Revises: d7a3e1f5b902
Create Date: 2026-11-28
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "e8b4f2a6c013"
down_revision = "d7a3e1f5b902"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "mailbox_remediation_policies",
        sa.Column("last_heartbeat_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("mailbox_remediation_policies", "last_heartbeat_at")
