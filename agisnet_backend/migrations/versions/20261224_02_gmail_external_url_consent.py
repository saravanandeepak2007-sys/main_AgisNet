"""Separate consent for external URL reputation providers on Gmail messages.

Revision ID: 20261224_02
Revises: 20261224_01
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "20261224_02"
down_revision: Union[str, None] = "20261224_01"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "gmail_connections",
        sa.Column("external_url_analysis_consent", sa.Boolean(), nullable=False, server_default=sa.false()),
    )


def downgrade() -> None:
    op.drop_column("gmail_connections", "external_url_analysis_consent")
