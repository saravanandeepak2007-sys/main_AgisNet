"""Create Gmail connection, OAuth state, message metadata and webhook dedupe tables.

Revision ID: 20261221_01
Revises:
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "20261221_01"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "gmail_connections",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("install_id", sa.String(22), nullable=False),
        sa.Column("account_email_ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("account_email_fingerprint", sa.LargeBinary(32), nullable=False),
        sa.Column("refresh_token_ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("granted_scopes", sa.Text(), nullable=False),
        sa.Column("history_cursor", sa.String(64)),
        sa.Column("history_page_token", sa.String(2048)),
        sa.Column("initial_page_token", sa.String(2048)),
        sa.Column("watch_expiration_at", sa.DateTime(timezone=True)),
        sa.Column("status", sa.String(24), nullable=False, server_default="connected"),
        sa.Column("sync_status", sa.String(24), nullable=False, server_default="idle"),
        sa.Column("last_synced_at", sa.DateTime(timezone=True)),
        sa.Column("last_error_code", sa.String(64)),
        sa.Column("cloud_analysis_consent", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("consent_updated_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("disconnected_at", sa.DateTime(timezone=True)),
        sa.UniqueConstraint("install_id", "account_email_fingerprint", name="uq_gmail_connection_install_account"),
    )
    op.create_index("ix_gmail_connections_install_id", "gmail_connections", ["install_id"])
    op.create_index("ix_gmail_connections_status", "gmail_connections", ["status"])
    op.create_index("ix_gmail_connections_watch_expiration", "gmail_connections", ["watch_expiration_at"])
    op.create_table(
        "gmail_oauth_states",
        sa.Column("state_hash", sa.LargeBinary(32), primary_key=True),
        sa.Column("install_id", sa.String(22), nullable=False),
        sa.Column("connection_id", sa.String(36), sa.ForeignKey("gmail_connections.id", ondelete="CASCADE")),
        sa.Column("code_verifier_ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True)),
    )
    op.create_index("ix_gmail_oauth_states_install_id", "gmail_oauth_states", ["install_id"])
    op.create_index("ix_gmail_oauth_states_expiry", "gmail_oauth_states", ["expires_at"])
    op.create_table(
        "gmail_webhook_events",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("pubsub_message_id", sa.String(256), nullable=False),
        sa.Column("connection_id", sa.String(36), sa.ForeignKey("gmail_connections.id", ondelete="SET NULL")),
        sa.Column("history_id", sa.String(64)),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("processed_at", sa.DateTime(timezone=True)),
        sa.Column("status", sa.String(24), nullable=False, server_default="received"),
        sa.UniqueConstraint("pubsub_message_id", name="uq_gmail_webhook_pubsub_message"),
    )
    op.create_index("ix_gmail_webhook_received", "gmail_webhook_events", ["received_at"])
    op.create_table(
        "gmail_message_records",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("connection_id", sa.String(36), sa.ForeignKey("gmail_connections.id", ondelete="CASCADE"), nullable=False),
        sa.Column("gmail_message_id", sa.String(128), nullable=False),
        sa.Column("sender_ciphertext", sa.LargeBinary()),
        sa.Column("subject_ciphertext", sa.LargeBinary()),
        sa.Column("received_at", sa.DateTime(timezone=True)),
        sa.Column("completeness", sa.String(24), nullable=False, server_default="metadata_only"),
        sa.Column("analysis_status", sa.String(24), nullable=False, server_default="not_consented"),
        sa.Column("analysis_result", sa.JSON()),
        sa.Column("seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("connection_id", "gmail_message_id", name="uq_gmail_message_connection_id"),
    )
    op.create_index("ix_gmail_message_records_seen", "gmail_message_records", ["seen_at"])


def downgrade() -> None:
    op.drop_table("gmail_message_records")
    op.drop_table("gmail_webhook_events")
    op.drop_table("gmail_oauth_states")
    op.drop_table("gmail_connections")
