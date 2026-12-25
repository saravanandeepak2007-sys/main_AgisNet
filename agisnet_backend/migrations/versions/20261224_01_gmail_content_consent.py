"""Separate permission to read message bodies from Gemini sharing consent.

Revision ID: 20261224_01
Revises: 20261221_01
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "20261224_01"
down_revision: Union[str, None] = "20261221_01"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "gmail_connections",
        sa.Column("full_content_consent", sa.Boolean(), nullable=False, server_default=sa.false()),
    )


def downgrade() -> None:
    op.drop_column("gmail_connections", "full_content_consent")
