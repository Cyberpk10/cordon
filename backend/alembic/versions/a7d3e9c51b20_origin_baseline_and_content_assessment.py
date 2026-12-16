"""sender-domain origin baseline columns + case content assessment

Revision ID: a7d3e9c51b20
Revises: c5e8a1d4f2b6
Create Date: 2026-12-15
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "a7d3e9c51b20"
down_revision: Union[str, Sequence[str], None] = "c5e8a1d4f2b6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("sender_observations") as batch:
        batch.add_column(sa.Column("origin_netblock", sa.String(), nullable=True))
        batch.add_column(sa.Column("sending_netblock", sa.String(), nullable=True))
        batch.add_column(sa.Column("origin_country", sa.String(), nullable=True))
    op.create_index(
        "ix_sender_observations_account_domain", "sender_observations", ["account_id", "from_domain"]
    )
    with op.batch_alter_table("cases") as batch:
        batch.add_column(sa.Column("content_assessment", sa.String(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("cases") as batch:
        batch.drop_column("content_assessment")
    op.drop_index("ix_sender_observations_account_domain", table_name="sender_observations")
    with op.batch_alter_table("sender_observations") as batch:
        batch.drop_column("origin_country")
        batch.drop_column("sending_netblock")
        batch.drop_column("origin_netblock")
