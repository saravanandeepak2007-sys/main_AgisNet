"""Durable Gmail connection, synchronization and webhook state."""
from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Index, Integer, LargeBinary, String, Text, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


class GmailConnection(Base):
    __tablename__ = "gmail_connections"
    __table_args__ = (
        UniqueConstraint("install_id", "account_email_fingerprint", name="uq_gmail_connection_install_account"),
        Index("ix_gmail_connections_watch_expiration", "watch_expiration_at"),
        Index("ix_gmail_connections_status", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    install_id: Mapped[str] = mapped_column(String(22), nullable=False, index=True)
    account_email_ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    account_email_fingerprint: Mapped[bytes] = mapped_column(LargeBinary(32), nullable=False)
    refresh_token_ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    granted_scopes: Mapped[str] = mapped_column(Text, nullable=False)
    history_cursor: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    history_page_token: Mapped[Optional[str]] = mapped_column(String(2048), nullable=True)
    initial_page_token: Mapped[Optional[str]] = mapped_column(String(2048), nullable=True)
    watch_expiration_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="connected")
    sync_status: Mapped[str] = mapped_column(String(24), nullable=False, default="idle")
    last_synced_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error_code: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    full_content_consent: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # Consent to transmit message text to the optional Gemini provider. Kept as the
    # existing column/API name for compatibility; it no longer controls Gmail reads.
    cloud_analysis_consent: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # External URL reputation providers receive extracted URLs, independently of Gemini.
    external_url_analysis_consent: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    consent_updated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    disconnected_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    oauth_states: Mapped[list["GmailOAuthState"]] = relationship(back_populates="connection", cascade="all, delete-orphan")


class GmailOAuthState(Base):
    __tablename__ = "gmail_oauth_states"
    __table_args__ = (Index("ix_gmail_oauth_states_expiry", "expires_at"),)

    state_hash: Mapped[bytes] = mapped_column(LargeBinary(32), primary_key=True)
    install_id: Mapped[str] = mapped_column(String(22), nullable=False, index=True)
    connection_id: Mapped[Optional[str]] = mapped_column(ForeignKey("gmail_connections.id", ondelete="CASCADE"), nullable=True)
    code_verifier_ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    consumed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    connection: Mapped[Optional[GmailConnection]] = relationship(back_populates="oauth_states")


class GmailWebhookEvent(Base):
    __tablename__ = "gmail_webhook_events"
    __table_args__ = (
        UniqueConstraint("pubsub_message_id", name="uq_gmail_webhook_pubsub_message"),
        Index("ix_gmail_webhook_received", "received_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    pubsub_message_id: Mapped[str] = mapped_column(String(256), nullable=False)
    connection_id: Mapped[Optional[str]] = mapped_column(ForeignKey("gmail_connections.id", ondelete="SET NULL"), nullable=True)
    history_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    processed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="received")


class GmailMessageRecord(Base):
    """Minimal metadata only; message bodies and attachments are never persisted by mailbox sync."""
    __tablename__ = "gmail_message_records"
    __table_args__ = (
        UniqueConstraint("connection_id", "gmail_message_id", name="uq_gmail_message_connection_id"),
        Index("ix_gmail_message_records_seen", "seen_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    connection_id: Mapped[str] = mapped_column(ForeignKey("gmail_connections.id", ondelete="CASCADE"), nullable=False)
    gmail_message_id: Mapped[str] = mapped_column(String(128), nullable=False)
    sender_ciphertext: Mapped[Optional[bytes]] = mapped_column(LargeBinary, nullable=True)
    subject_ciphertext: Mapped[Optional[bytes]] = mapped_column(LargeBinary, nullable=True)
    received_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completeness: Mapped[str] = mapped_column(String(24), nullable=False, default="metadata_only")
    analysis_status: Mapped[str] = mapped_column(String(24), nullable=False, default="not_consented")
    analysis_result: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
