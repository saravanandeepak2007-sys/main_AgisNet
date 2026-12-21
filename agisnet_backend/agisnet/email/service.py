"""OAuth, consent, Gmail sync, watch renewal and Pub/Sub event handling."""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Optional
from urllib.parse import urlsplit

from sqlalchemy import delete, select
from sqlalchemy.orm import Session, sessionmaker

from ..core.settings import Settings
from ..orchestrator import AnalysisService
from .crypto import EmailTokenCipher
from .google_client import (
    GMAIL_SCOPE, GmailApiClient, GmailApiError, GoogleHttpsTransport, GoogleOAuthClient, GoogleOAuthConfig,
    HttpTransport, extract_message,
)
from .models import GmailConnection, GmailMessageRecord, GmailOAuthState, GmailWebhookEvent


@dataclass(frozen=True)
class EmailServiceConfig:
    oauth_client_id: str
    oauth_client_secret: str
    oauth_redirect_uri: str
    pubsub_topic: str
    max_messages_per_sync: int = 100
    retention_days: int = 30


class EmailServiceError(Exception):
    def __init__(self, code: str, status: int = 400) -> None:
        super().__init__(code)
        self.code, self.status = code, status


def config_from_settings(settings: Settings) -> EmailServiceConfig:
    required = (
        settings.google_oauth_client_id, settings.google_oauth_client_secret,
        settings.google_oauth_redirect_uri, settings.google_pubsub_topic,
    )
    if any(value is None for value in required):
        raise ValueError("Gmail OAuth and Pub/Sub settings are incomplete")
    redirect = urlsplit(settings.google_oauth_redirect_uri or "")
    webhook = urlsplit(settings.email_webhook_public_url or "")
    audience = urlsplit(settings.google_pubsub_audience or "")
    allowed_local_redirect = settings.env != "prod" and redirect.scheme == "http" and redirect.hostname in {"localhost", "127.0.0.1"}
    allowed_https_redirect = redirect.scheme == "https" and redirect.hostname == webhook.hostname
    if (redirect.username is not None or not redirect.hostname or redirect.path != "/v1/email/oauth/callback" or
            redirect.query or redirect.fragment or not (allowed_https_redirect or allowed_local_redirect)):
        raise ValueError("Gmail OAuth redirect URI is not an allowed callback")
    if (webhook.scheme != "https" or not webhook.hostname or webhook.username is not None or
            audience.scheme != "https" or not audience.hostname or audience.username is not None):
        raise ValueError("Gmail Pub/Sub webhook URL and audience must use HTTPS")
    if not (settings.google_pubsub_topic or "").startswith("projects/") or "/topics/" not in (settings.google_pubsub_topic or ""):
        raise ValueError("Gmail Pub/Sub topic name is invalid")
    if not (settings.google_pubsub_service_account or "").endswith(".gserviceaccount.com"):
        raise ValueError("Gmail Pub/Sub service account is invalid")
    database_url = settings.database_url.get_secret_value()  # type: ignore[union-attr]
    if settings.env == "prod" and not database_url.startswith("postgresql+psycopg://"):
        raise ValueError("Production Gmail integration requires PostgreSQL")
    return EmailServiceConfig(
        oauth_client_id=settings.google_oauth_client_id or "",
        oauth_client_secret=settings.google_oauth_client_secret.get_secret_value(),  # type: ignore[union-attr]
        oauth_redirect_uri=settings.google_oauth_redirect_uri or "",
        pubsub_topic=settings.google_pubsub_topic or "",
        max_messages_per_sync=settings.email_max_messages_per_sync,
        retention_days=settings.email_sync_retention_days,
    )


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


class GmailEmailService:
    def __init__(self, sessions: sessionmaker[Session], cipher: EmailTokenCipher,
                 config: EmailServiceConfig, *, transport: Optional[HttpTransport] = None,
                 analysis_service: Optional[AnalysisService] = None,
                 clock: Callable[[], float] = time.time) -> None:
        self.sessions, self.cipher, self.config = sessions, cipher, config
        self.clock = clock
        self.transport = transport or GoogleHttpsTransport()
        self.oauth = GoogleOAuthClient(GoogleOAuthConfig(config.oauth_client_id, config.oauth_client_secret,
                                                         config.oauth_redirect_uri), self.transport, clock=clock)
        self.gmail = GmailApiClient(self.transport, clock=clock)
        self.analysis_service = analysis_service

    def start_oauth(self, install_id: str) -> str:
        state = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(64)
        state_hash = hashlib.sha256(state.encode("ascii")).digest()
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
        now = datetime.fromtimestamp(self.clock(), timezone.utc)
        encrypted_verifier = self.cipher.encrypt(verifier, associated_data=f"gmail-oauth:{state_hash.hex()}")
        with self.sessions.begin() as db:
            db.add(GmailOAuthState(
                state_hash=state_hash, install_id=install_id,
                code_verifier_ciphertext=encrypted_verifier,
                created_at=now, expires_at=now + timedelta(minutes=10),
            ))
        return self.oauth.authorization_url(state=state, code_challenge=challenge)

    def complete_oauth(self, *, state: str, code: str) -> str:
        if not state or len(state) > 256 or not code or len(code) > 4096:
            raise EmailServiceError("oauth_callback_invalid", 400)
        state_hash = hashlib.sha256(state.encode("utf-8")).digest()
        now = datetime.fromtimestamp(self.clock(), timezone.utc)
        with self.sessions.begin() as db:
            oauth_state = db.scalar(select(GmailOAuthState).where(GmailOAuthState.state_hash == state_hash).with_for_update())
            if oauth_state is None or oauth_state.consumed_at is not None or _as_utc(oauth_state.expires_at) <= now:
                raise EmailServiceError("oauth_state_invalid_or_expired", 400)
            oauth_state.consumed_at = now
            install_id = oauth_state.install_id
            verifier = self.cipher.decrypt(oauth_state.code_verifier_ciphertext,
                                           associated_data=f"gmail-oauth:{state_hash.hex()}")

        tokens = self.oauth.exchange_code(code, verifier)
        scopes = set(str(tokens.get("scope", "")).split())
        if GMAIL_SCOPE not in scopes:
            raise EmailServiceError("gmail_read_scope_not_granted", 403)
        access_token = tokens["access_token"]
        profile = self.gmail.profile(access_token)
        account = profile.get("emailAddress")
        history_id = profile.get("historyId")
        if not isinstance(account, str) or "@" not in account or not isinstance(history_id, str):
            raise GmailApiError(502, "gmail_invalid_profile")

        account = account.casefold()
        account_fingerprint = self.cipher.fingerprint(account, purpose="gmail-account")
        now = datetime.fromtimestamp(self.clock(), timezone.utc)
        with self.sessions.begin() as db:
            existing = db.scalar(select(GmailConnection).where(
                GmailConnection.install_id == install_id,
                GmailConnection.account_email_fingerprint == account_fingerprint,
            ).with_for_update())
            connection_id = existing.id if existing else str(uuid.uuid4())
            refresh_token = tokens.get("refresh_token")
            if not isinstance(refresh_token, str) or not refresh_token:
                if existing is None or existing.status != "connected":
                    raise EmailServiceError("google_refresh_token_missing", 502)
                encrypted_token = existing.refresh_token_ciphertext
            else:
                encrypted_token = self.cipher.encrypt(refresh_token,
                                                      associated_data=f"gmail-connection:{connection_id}:refresh-token")
            if existing is None:
                connection = GmailConnection(
                    id=connection_id, install_id=install_id,
                    account_email_ciphertext=self.cipher.encrypt(account,
                        associated_data=f"gmail-connection:{connection_id}:account-email"),
                    account_email_fingerprint=account_fingerprint,
                    refresh_token_ciphertext=encrypted_token, granted_scopes=" ".join(sorted(scopes)),
                    history_cursor=None, status="connected", sync_status="pending",
                    cloud_analysis_consent=False, created_at=now, updated_at=now,
                )
                db.add(connection)
            else:
                existing.account_email_ciphertext = self.cipher.encrypt(account,
                    associated_data=f"gmail-connection:{connection_id}:account-email")
                existing.refresh_token_ciphertext = encrypted_token
                existing.granted_scopes = " ".join(sorted(scopes))
                existing.history_cursor = None
                existing.status, existing.sync_status = "connected", "pending"
                existing.last_error_code = None
                existing.disconnected_at = None
                existing.updated_at = now
            connection = existing

        try:
            self._start_watch(connection_id, access_token)
            self.sync_connection(connection_id, known_access_token=access_token, initial=True)
        except GmailApiError as exc:
            self._set_error(connection_id, exc.code)
        return connection_id

    def list_connections(self, install_id: str) -> list[dict[str, Any]]:
        with self.sessions() as db:
            rows = db.scalars(select(GmailConnection).where(
                GmailConnection.install_id == install_id, GmailConnection.status != "disconnected",
            ).order_by(GmailConnection.created_at.desc())).all()
            return [self._public_connection(row) for row in rows]

    def list_messages(self, install_id: str, connection_id: str, limit: int = 50) -> list[dict[str, Any]]:
        if not 1 <= limit <= 100:
            raise EmailServiceError("invalid_limit", 422)
        with self.sessions() as db:
            connection = db.scalar(select(GmailConnection.id).where(
                GmailConnection.id == connection_id, GmailConnection.install_id == install_id,
                GmailConnection.status == "connected",
            ))
            if connection is None:
                raise EmailServiceError("gmail_connection_not_found", 404)
            rows = db.scalars(select(GmailMessageRecord).where(
                GmailMessageRecord.connection_id == connection_id,
            ).order_by(GmailMessageRecord.received_at.desc().nullslast(), GmailMessageRecord.seen_at.desc()).limit(limit)).all()
            return [{
                "id": row.gmail_message_id,
                "sender": self._decrypt_message_field(row, "sender", row.sender_ciphertext),
                "subject": self._decrypt_message_field(row, "subject", row.subject_ciphertext),
                "received_at": row.received_at.isoformat() if row.received_at else None,
                "completeness": row.completeness, "analysis_status": row.analysis_status,
                "analysis_result": row.analysis_result,
            } for row in rows]

    def set_cloud_analysis_consent(self, install_id: str, connection_id: str, enabled: bool) -> dict[str, Any]:
        now = datetime.fromtimestamp(self.clock(), timezone.utc)
        with self.sessions.begin() as db:
            row = db.scalar(select(GmailConnection).where(
                GmailConnection.id == connection_id, GmailConnection.install_id == install_id,
                GmailConnection.status == "connected",
            ).with_for_update())
            if row is None:
                raise EmailServiceError("gmail_connection_not_found", 404)
            row.cloud_analysis_consent = enabled
            row.consent_updated_at = now
            row.updated_at = now
            if not enabled:
                row.sync_status = "metadata_only"
        return self._public_connection(row)

    def disconnect(self, install_id: str, connection_id: str) -> str:
        with self.sessions.begin() as db:
            row = db.scalar(select(GmailConnection).where(
                GmailConnection.id == connection_id, GmailConnection.install_id == install_id,
            ).with_for_update())
            if row is None:
                raise EmailServiceError("gmail_connection_not_found", 404)
            token = self.cipher.decrypt(row.refresh_token_ciphertext,
                                        associated_data=f"gmail-connection:{row.id}:refresh-token")
            row.status, row.sync_status = "revocation_pending", "stopped"
            row.cloud_analysis_consent = False
            row.updated_at = datetime.fromtimestamp(self.clock(), timezone.utc)
            row.disconnected_at = row.updated_at
            db.execute(delete(GmailMessageRecord).where(GmailMessageRecord.connection_id == connection_id))
            db.execute(delete(GmailWebhookEvent).where(GmailWebhookEvent.connection_id == connection_id))
        try:
            self.oauth.revoke(token)
        except GmailApiError:
            return "revocation_pending"
        with self.sessions.begin() as db:
            row = db.get(GmailConnection, connection_id)
            if row is not None and row.install_id == install_id:
                db.delete(row)
        return "disconnected"

    def delete_all_user_data(self, install_id: str) -> dict[str, int]:
        connections = self.list_connections(install_id)
        results = [self.disconnect(install_id, row["id"]) for row in connections]
        with self.sessions.begin() as db:
            db.execute(delete(GmailOAuthState).where(GmailOAuthState.install_id == install_id))
            db.execute(delete(GmailWebhookEvent).where(
                GmailWebhookEvent.connection_id.in_([row["id"] for row in connections]),
            ))
        return {
            "connections_removed": sum(result == "disconnected" for result in results),
            "revocations_pending": sum(result == "revocation_pending" for result in results),
        }

    def sync_connection(self, connection_id: str, *, known_access_token: Optional[str] = None,
                        initial: bool = False) -> dict[str, int]:
        with self.sessions.begin() as db:
            row = db.scalar(select(GmailConnection).where(GmailConnection.id == connection_id).with_for_update())
            if row is None or row.status != "connected":
                raise EmailServiceError("gmail_connection_not_found", 404)
            row.sync_status = "syncing"
            cursor, initial_page_token, history_page_token = row.history_cursor, row.initial_page_token, row.history_page_token
            consent = row.cloud_analysis_consent
            encrypted_token = row.refresh_token_ciphertext

        try:
            if known_access_token:
                access_token = known_access_token
            else:
                refresh_token = self.cipher.decrypt(encrypted_token,
                                                    associated_data=f"gmail-connection:{connection_id}:refresh-token")
                token_response = self.oauth.refresh(refresh_token)
                access_token = token_response["access_token"]
            if initial_page_token or (initial and cursor):
                message_ids, next_initial_page_token = self.gmail.list_inbox(
                    access_token, self.config.max_messages_per_sync, initial_page_token,
                )
                next_cursor = cursor
                next_history_page_token = None
            elif cursor:
                message_ids, page_cursor, next_history_page_token = self.gmail.history(
                    access_token, cursor, self.config.max_messages_per_sync, history_page_token,
                )
                next_cursor = page_cursor if next_history_page_token is None else cursor
                next_initial_page_token = None
            else:
                profile = self.gmail.profile(access_token)
                next_cursor = profile.get("historyId")
                message_ids, next_initial_page_token = self.gmail.list_inbox(access_token, self.config.max_messages_per_sync)
                next_history_page_token = None
                if not isinstance(next_cursor, str):
                    raise GmailApiError(502, "gmail_invalid_profile")
            count = 0
            for message_id in dict.fromkeys(message_ids):
                with self.sessions() as db:
                    current_status = db.scalar(select(GmailConnection.status).where(GmailConnection.id == connection_id))
                    if current_status != "connected":
                        raise EmailServiceError("gmail_connection_not_found", 404)
                    existing = db.scalar(select(GmailMessageRecord).where(
                        GmailMessageRecord.connection_id == connection_id,
                        GmailMessageRecord.gmail_message_id == message_id,
                    ))
                    if existing is not None and existing.analysis_status == ("completed" if consent else "not_consented"):
                        continue
                message = self.gmail.message(access_token, message_id, full=consent)
                extracted = extract_message(message)
                internal_date = message.get("internalDate")
                received_at = None
                if isinstance(internal_date, str) and internal_date.isdigit():
                    received_at = datetime.fromtimestamp(int(internal_date) / 1000, timezone.utc)
                analysis_result: Optional[dict[str, Any]] = None
                completeness = "metadata_only"
                analysis_status = "not_consented"
                if consent:
                    completeness = "partial_text"
                    analysis_status = "no_body"
                    if self.analysis_service is None:
                        analysis_status = "analysis_unavailable"
                    else:
                        text = "\n".join(part for part in (extracted["subject"], extracted["body"]) if part)
                        if text:
                            result = self.analysis_service.analyze(text, kind="email", sender=extracted["sender"] or None)
                            analysis_result = result.model_dump(mode="json")
                            analysis_status = "completed"
                        if extracted.get("body_truncated"):
                            completeness = "partial_text_truncated"
                now = datetime.fromtimestamp(self.clock(), timezone.utc)
                with self.sessions.begin() as db:
                    current_status = db.scalar(select(GmailConnection.status).where(GmailConnection.id == connection_id))
                    if current_status != "connected":
                        raise EmailServiceError("gmail_connection_not_found", 404)
                    record = db.scalar(select(GmailMessageRecord).where(
                        GmailMessageRecord.connection_id == connection_id,
                        GmailMessageRecord.gmail_message_id == message_id,
                    ).with_for_update())
                    if record is None:
                        record = GmailMessageRecord(connection_id=connection_id, gmail_message_id=message_id, seen_at=now)
                        db.add(record)
                    record.sender_ciphertext = self._encrypt_message_field(connection_id, message_id, "sender", extracted["sender"][:512])
                    record.subject_ciphertext = self._encrypt_message_field(connection_id, message_id, "subject", extracted["subject"][:998])
                    record.received_at = received_at
                    record.completeness = completeness
                    record.analysis_status = analysis_status
                    record.analysis_result = analysis_result
                    record.seen_at = now
                count += 1
            now = datetime.fromtimestamp(self.clock(), timezone.utc)
            with self.sessions.begin() as db:
                row = db.scalar(select(GmailConnection).where(GmailConnection.id == connection_id).with_for_update())
                if row is not None and row.status == "connected":
                    row.history_cursor = next_cursor or row.history_cursor
                    row.initial_page_token = next_initial_page_token
                    row.history_page_token = next_history_page_token
                    row.last_synced_at = now
                    row.sync_status = ("partial" if next_initial_page_token
                                       else "completed" if consent else "metadata_only")
                    row.last_error_code = None
                    row.updated_at = now
            return {"processed": count, "metadata_only": 0 if consent else count}
        except GmailApiError as exc:
            if exc.code == "gmail_history_expired" and not initial:
                with self.sessions.begin() as db:
                    row = db.get(GmailConnection, connection_id)
                    if row is not None and row.status == "connected":
                        row.history_cursor = None
                        row.initial_page_token = None
                        row.history_page_token = None
                        row.sync_status = "pending"
                        row.last_error_code = None
                return self.sync_connection(connection_id, initial=True)
            self._set_error(connection_id, exc.code, reauth=exc.status_code == 401)
            raise
        except EmailServiceError:
            raise
        except Exception:
            self._set_error(connection_id, "email_sync_failed")
            raise EmailServiceError("email_sync_failed", 503) from None

    def process_pubsub_event(self, message_id: str, account_email: str, history_id: str) -> bool:
        now = datetime.fromtimestamp(self.clock(), timezone.utc)
        with self.sessions.begin() as db:
            event = db.scalar(select(GmailWebhookEvent).where(
                GmailWebhookEvent.pubsub_message_id == message_id,
            ).with_for_update())
            if event is not None:
                if event.status == "processed" or (
                    event.status == "processing" and _as_utc(event.received_at) > now - timedelta(minutes=5)
                ):
                    return False
            if event is None:
                event = GmailWebhookEvent(pubsub_message_id=message_id, received_at=now,
                                          history_id=history_id, status="processing")
                db.add(event)
            else:
                event.status, event.received_at = "processing", now
                event.history_id = history_id
            connection = db.scalar(select(GmailConnection).where(
                GmailConnection.account_email_fingerprint == self.cipher.fingerprint(account_email, purpose="gmail-account"),
                GmailConnection.status == "connected",
            ))
            if connection is None:
                event.status, event.processed_at = "ignored", now
                return True
            event.connection_id = connection.id
            connection_id = connection.id
        try:
            self.sync_connection(connection_id)
        except (GmailApiError, EmailServiceError):
            with self.sessions.begin() as db:
                event = db.scalar(select(GmailWebhookEvent).where(GmailWebhookEvent.pubsub_message_id == message_id))
                if event is not None:
                    event.status = "retry"
            raise
        with self.sessions.begin() as db:
            event = db.scalar(select(GmailWebhookEvent).where(GmailWebhookEvent.pubsub_message_id == message_id))
            if event is not None:
                event.status, event.processed_at = "processed", datetime.fromtimestamp(self.clock(), timezone.utc)
        return True

    def renew_due_watches(self, *, margin_hours: int = 24) -> int:
        now = datetime.fromtimestamp(self.clock(), timezone.utc)
        due_before = now + timedelta(hours=margin_hours)
        with self.sessions() as db:
            ids = db.scalars(select(GmailConnection.id).where(
                GmailConnection.status == "connected",
                (GmailConnection.watch_expiration_at.is_(None)) | (GmailConnection.watch_expiration_at <= due_before),
            )).all()
        renewed = 0
        for connection_id in ids:
            try:
                access_token = self._access_token(connection_id)
                self._start_watch(connection_id, access_token)
                renewed += 1
            except (GmailApiError, EmailServiceError):
                continue
        return renewed

    def retry_pending_revocations(self) -> int:
        with self.sessions() as db:
            ids = db.scalars(select(GmailConnection.id).where(GmailConnection.status == "revocation_pending")).all()
        completed = 0
        for connection_id in ids:
            try:
                with self.sessions() as db:
                    row = db.get(GmailConnection, connection_id)
                    if row is None or row.status != "revocation_pending":
                        continue
                    token = self.cipher.decrypt(
                        row.refresh_token_ciphertext,
                        associated_data=f"gmail-connection:{connection_id}:refresh-token",
                    )
                self.oauth.revoke(token)
            except GmailApiError:
                continue
            with self.sessions.begin() as db:
                row = db.get(GmailConnection, connection_id)
                if row is not None and row.status == "revocation_pending":
                    db.delete(row)
                    completed += 1
        return completed

    def sync_all_connected(self) -> dict[str, int]:
        """Periodic history reconciliation recovers notifications lost by Pub/Sub delivery."""
        with self.sessions() as db:
            ids = db.scalars(select(GmailConnection.id).where(GmailConnection.status == "connected")).all()
        succeeded = failed = 0
        for connection_id in ids:
            try:
                self.sync_connection(connection_id)
                succeeded += 1
            except (GmailApiError, EmailServiceError):
                failed += 1
        return {"succeeded": succeeded, "failed": failed}

    def purge_expired_local_data(self) -> dict[str, int]:
        """Delete stale message metadata, webhook IDs and OAuth states; retain active tokens."""
        now = datetime.fromtimestamp(self.clock(), timezone.utc)
        cutoff = now - timedelta(days=self.config.retention_days)
        with self.sessions.begin() as db:
            messages = db.execute(delete(GmailMessageRecord).where(GmailMessageRecord.seen_at < cutoff)).rowcount or 0
            events = db.execute(delete(GmailWebhookEvent).where(GmailWebhookEvent.received_at < cutoff)).rowcount or 0
            states = db.execute(delete(GmailOAuthState).where(
                (GmailOAuthState.expires_at < now) | GmailOAuthState.consumed_at.is_not(None),
            )).rowcount or 0
        return {"messages": int(messages), "webhook_events": int(events), "oauth_states": int(states)}

    def _access_token(self, connection_id: str) -> str:
        with self.sessions() as db:
            row = db.get(GmailConnection, connection_id)
            if row is None or row.status != "connected":
                raise EmailServiceError("gmail_connection_not_found", 404)
            encrypted = row.refresh_token_ciphertext
        refresh = self.cipher.decrypt(encrypted, associated_data=f"gmail-connection:{connection_id}:refresh-token")
        return self.oauth.refresh(refresh)["access_token"]

    def _start_watch(self, connection_id: str, access_token: str) -> None:
        result = self.gmail.start_watch(access_token, self.config.pubsub_topic)
        history_id, expiration = result.get("historyId"), result.get("expiration")
        if not isinstance(history_id, str) or not isinstance(expiration, str) or not expiration.isdigit():
            raise GmailApiError(502, "gmail_invalid_watch_response")
        now = datetime.fromtimestamp(self.clock(), timezone.utc)
        with self.sessions.begin() as db:
            row = db.scalar(select(GmailConnection).where(GmailConnection.id == connection_id).with_for_update())
            if row is not None:
                if row.history_cursor is None:
                    row.history_cursor = history_id
                row.watch_expiration_at = datetime.fromtimestamp(int(expiration) / 1000, timezone.utc)
                row.updated_at = now
                row.last_error_code = None

    def _set_error(self, connection_id: str, code: str, *, reauth: bool = False) -> None:
        now = datetime.fromtimestamp(self.clock(), timezone.utc)
        with self.sessions.begin() as db:
            row = db.get(GmailConnection, connection_id)
            if row is not None:
                row.sync_status, row.last_error_code, row.updated_at = "failed", code[:64], now
                if reauth:
                    row.status = "reauth_required"

    def _public_connection(self, row: GmailConnection) -> dict[str, Any]:
        account = self.cipher.decrypt(row.account_email_ciphertext,
                                      associated_data=f"gmail-connection:{row.id}:account-email")
        return {
            "id": row.id,
            "account_email": account,
            "status": row.status,
            "sync_status": row.sync_status,
            "cloud_analysis_consent": row.cloud_analysis_consent,
            "last_synced_at": row.last_synced_at.isoformat() if row.last_synced_at else None,
            "watch_expiration_at": row.watch_expiration_at.isoformat() if row.watch_expiration_at else None,
            "last_error_code": row.last_error_code,
        }

    def _encrypt_message_field(self, connection_id: str, message_id: str, field: str, value: str) -> Optional[bytes]:
        return self.cipher.encrypt(value, associated_data=f"gmail-message:{connection_id}:{message_id}:{field}") if value else None

    def _decrypt_message_field(self, row: GmailMessageRecord, field: str, value: Optional[bytes]) -> Optional[str]:
        if value is None:
            return None
        return self.cipher.decrypt(value, associated_data=f"gmail-message:{row.connection_id}:{row.gmail_message_id}:{field}")


def parse_pubsub_push(body: dict[str, Any]) -> tuple[str, str, str]:
    message = body.get("message") if isinstance(body, dict) else None
    if not isinstance(message, dict):
        raise EmailServiceError("pubsub_payload_invalid", 400)
    message_id, encoded = message.get("messageId"), message.get("data")
    if not isinstance(message_id, str) or not message_id or len(message_id) > 256 or not isinstance(encoded, str) or len(encoded) > 8192:
        raise EmailServiceError("pubsub_payload_invalid", 400)
    try:
        payload = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        raise EmailServiceError("pubsub_payload_invalid", 400) from None
    email, history_id = payload.get("emailAddress"), payload.get("historyId")
    if not isinstance(email, str) or len(email) > 320 or not isinstance(history_id, str) or not history_id.isdigit():
        raise EmailServiceError("pubsub_payload_invalid", 400)
    return message_id, email.lower(), history_id
