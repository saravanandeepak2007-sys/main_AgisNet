"""OAuth, consent, Gmail sync, watch renewal and Pub/Sub event handling."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Optional
from urllib.parse import urlsplit

from sqlalchemy import delete, select
from sqlalchemy.orm import Session, sessionmaker

from ..core.settings import Settings
from ..orchestrator import AnalysisInputError, AnalysisService
from .crypto import EmailTokenCipher
from .database import normalize_database_url
from .google_client import (
    GMAIL_SCOPE, GmailApiClient, GmailApiError, GoogleHttpsTransport, GoogleOAuthClient, GoogleOAuthConfig,
    HttpTransport, extract_message,
)
from .models import GmailConnection, GmailMessageRecord, GmailOAuthState, GmailWebhookEvent


@dataclass(frozen=True)
class EmailServiceConfig:
    oauth_client_id: str
    oauth_client_secret: str = field(repr=False)
    oauth_redirect_uri: str
    pubsub_topic: str
    max_messages_per_sync: int = 100
    retention_days: int = 30
    body_analysis_enabled: bool = False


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
    allowed_local_redirect = settings.env in {"dev", "test"} and redirect.scheme == "http" and redirect.hostname in {"localhost", "127.0.0.1"}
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
    if settings.env in {"prod", "staging"} and normalize_database_url(database_url).drivername != "postgresql+psycopg":
        raise ValueError("Production and staging Gmail integration requires PostgreSQL")
    if settings.env == "staging":
        from .database import validate_staging_database

        origin = settings.staging_backend_origin
        project = settings.staging_google_project_id or ""
        if (not origin or origin != f"https://{redirect.hostname}"
                or not re.fullmatch(r"[a-z0-9.-]*[a-z0-9]", redirect.hostname or "")
                or redirect.hostname == "main-agisnet.onrender.com"
                or settings.google_oauth_redirect_uri != origin + "/v1/email/oauth/callback"
                or settings.email_webhook_public_url != origin + "/v1/email/webhooks/gmail"
                or settings.google_pubsub_audience != settings.email_webhook_public_url):
            raise ValueError("Gmail staging HTTPS origins and routes must match")
        if (not re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", project)
                or not re.fullmatch(rf"projects/{project}/topics/[A-Za-z][A-Za-z0-9._~+%-]{{2,254}}",
                                    settings.google_pubsub_topic or "")
                or not re.fullmatch(rf"projects/{project}/subscriptions/[A-Za-z][A-Za-z0-9._~+%-]{{2,254}}",
                                    settings.google_pubsub_subscription or "")
                or not re.fullmatch(rf"[a-z][a-z0-9-]{{4,28}}[a-z0-9]@{project}\.iam\.gserviceaccount\.com",
                                    settings.google_pubsub_service_account or "")):
            raise ValueError("Gmail staging Pub/Sub project mismatch")
        validate_staging_database(normalize_database_url(database_url), settings.staging_database_host,
                                  settings.staging_database_name)
    return EmailServiceConfig(
        oauth_client_id=settings.google_oauth_client_id or "",
        oauth_client_secret=settings.google_oauth_client_secret.get_secret_value(),  # type: ignore[union-attr]
        oauth_redirect_uri=settings.google_oauth_redirect_uri or "",
        pubsub_topic=settings.google_pubsub_topic or "",
        max_messages_per_sync=settings.email_max_messages_per_sync,
        retention_days=settings.email_sync_retention_days,
        body_analysis_enabled=settings.email_body_analysis_enabled,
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
        if (not isinstance(account, str) or len(account) > 320 or not re.fullmatch(r"[^\s@]+@[^\s@]+", account)
                or not isinstance(history_id, str) or not re.fullmatch(r"[1-9][0-9]{0,19}", history_id)):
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
            if existing is not None and existing.status == "revocation_pending":
                raise EmailServiceError("gmail_revocation_pending", 409)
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
                existing.history_page_token = None
                existing.initial_page_token = None
                existing.watch_expiration_at = None
                existing.status, existing.sync_status = "connected", "pending"
                existing.last_error_code = None
                existing.disconnected_at = None
                existing.updated_at = now
                existing.full_content_consent = False
                existing.cloud_analysis_consent = False
                existing.external_url_analysis_consent = False
                db.execute(GmailMessageRecord.__table__.update()
                           .where(GmailMessageRecord.connection_id == connection_id)
                           .values(analysis_status="not_consented", analysis_result=None, completeness="metadata_only"))
            connection = existing

        try:
            watch_cursor = self._start_watch(connection_id, access_token)
            self.sync_connection(connection_id, known_access_token=access_token, initial=True,
                                 initial_cursor=watch_cursor)
        except GmailApiError as exc:
            self._set_error(connection_id, exc.code, reauth=exc.status_code == 401)
        return connection_id

    def list_connections(self, install_id: str) -> list[dict[str, Any]]:
        with self.sessions() as db:
            rows = db.scalars(select(GmailConnection).where(
                GmailConnection.install_id == install_id, GmailConnection.status != "disconnected",
            ).order_by(GmailConnection.created_at.desc())).all()
            return [self._public_connection(row) for row in rows]

    def list_message_page(self, install_id: str, connection_id: str, *, limit: int = 50,
                          search: Optional[str] = None, page_token: Optional[str] = None) -> dict[str, Any]:
        if not 1 <= limit <= 100:
            raise EmailServiceError("invalid_limit", 422)
        if search is not None and (not isinstance(search, str) or len(search) > 200):
            raise EmailServiceError("invalid_search", 422)
        anchor_id: Optional[int] = None
        if page_token is not None:
            if not isinstance(page_token, str) or re.fullmatch(r"[A-Za-z0-9_-]{1,32}", page_token) is None:
                raise EmailServiceError("gmail_page_token_invalid", 422)
            try:
                decoded = base64.urlsafe_b64decode(page_token + "=" * (-len(page_token) % 4)).decode("ascii")
                anchor_id = int(decoded)
            except (ValueError, UnicodeDecodeError):
                raise EmailServiceError("gmail_page_token_invalid", 422) from None
            if anchor_id <= 0:
                raise EmailServiceError("gmail_page_token_invalid", 422)
        with self.sessions() as db:
            connection = db.scalar(select(GmailConnection.id).where(
                GmailConnection.id == connection_id, GmailConnection.install_id == install_id,
                GmailConnection.status == "connected",
            ))
            if connection is None:
                raise EmailServiceError("gmail_connection_not_found", 404)
            rows = db.scalars(select(GmailMessageRecord).where(
                GmailMessageRecord.connection_id == connection_id,
            ).order_by(GmailMessageRecord.received_at.desc().nullslast(), GmailMessageRecord.id.desc())).all()
            messages = [{
                "_row_id": row.id,
                "id": row.gmail_message_id,
                "sender": self._decrypt_message_field(row, "sender", row.sender_ciphertext),
                "subject": self._decrypt_message_field(row, "subject", row.subject_ciphertext),
                "received_at": row.received_at.isoformat() if row.received_at else None,
                "completeness": row.completeness, "analysis_status": row.analysis_status,
                "analysis_result": row.analysis_result,
            } for row in rows]
            needle = search.strip().casefold() if search else ""
            if needle:
                messages = [message for message in messages if needle in
                            f"{message['sender'] or ''} {message['subject'] or ''}".casefold()]
            start = 0
            if anchor_id is not None:
                index = next((index for index, message in enumerate(messages) if message["_row_id"] == anchor_id), None)
                if index is None:
                    raise EmailServiceError("gmail_page_token_invalid", 422)
                start = index + 1
            selected = messages[start:start + limit]
            has_more = start + limit < len(messages)
            next_page_token = None
            if has_more and selected:
                next_page_token = base64.urlsafe_b64encode(str(selected[-1]["_row_id"]).encode("ascii")).decode("ascii").rstrip("=")
            for message in selected:
                message.pop("_row_id", None)
            return {"messages": selected, "next_page_token": next_page_token}

    def list_messages(self, install_id: str, connection_id: str, limit: int = 50) -> list[dict[str, Any]]:
        """Compatibility helper for internal callers that need only the first message page."""
        return self.list_message_page(install_id, connection_id, limit=limit)["messages"]

    def set_full_content_consent(self, install_id: str, connection_id: str, enabled: bool) -> dict[str, Any]:
        """Allow full-message reads only after a separate, explicit user choice."""
        now = datetime.fromtimestamp(self.clock(), timezone.utc)
        with self.sessions.begin() as db:
            row = db.scalar(select(GmailConnection).where(
                GmailConnection.id == connection_id, GmailConnection.install_id == install_id,
                GmailConnection.status == "connected",
            ).with_for_update())
            if row is None:
                raise EmailServiceError("gmail_connection_not_found", 404)
            row.full_content_consent = enabled
            row.consent_updated_at = now
            row.updated_at = now
            if not enabled:
                row.cloud_analysis_consent = False
                row.external_url_analysis_consent = False
                db.execute(
                    GmailMessageRecord.__table__.update()
                    .where(GmailMessageRecord.connection_id == connection_id)
                    .values(analysis_status="not_consented", analysis_result=None, completeness="metadata_only")
                )
        return self._public_connection(row)

    def set_external_url_analysis_consent(self, install_id: str, connection_id: str, enabled: bool) -> dict[str, Any]:
        """Control whether extracted URLs from analyzed Gmail bodies may reach reputation providers."""
        now = datetime.fromtimestamp(self.clock(), timezone.utc)
        with self.sessions.begin() as db:
            row = db.scalar(select(GmailConnection).where(
                GmailConnection.id == connection_id, GmailConnection.install_id == install_id,
                GmailConnection.status == "connected",
            ).with_for_update())
            if row is None:
                raise EmailServiceError("gmail_connection_not_found", 404)
            if enabled and not row.full_content_consent:
                raise EmailServiceError("gmail_full_content_consent_required", 403)
            row.external_url_analysis_consent = enabled
            row.consent_updated_at = now
            row.updated_at = now
            db.execute(
                GmailMessageRecord.__table__.update()
                .where(GmailMessageRecord.connection_id == connection_id)
                .values(analysis_status="not_analyzed", analysis_result=None)
            )
        return self._public_connection(row)

    def set_cloud_analysis_consent(self, install_id: str, connection_id: str, enabled: bool) -> dict[str, Any]:
        """Control whether a user-approved message analysis may send text to Gemini."""
        now = datetime.fromtimestamp(self.clock(), timezone.utc)
        with self.sessions.begin() as db:
            row = db.scalar(select(GmailConnection).where(
                GmailConnection.id == connection_id, GmailConnection.install_id == install_id,
                GmailConnection.status == "connected",
            ).with_for_update())
            if row is None:
                raise EmailServiceError("gmail_connection_not_found", 404)
            if enabled and not row.full_content_consent:
                raise EmailServiceError("gmail_full_content_consent_required", 403)
            row.cloud_analysis_consent = enabled
            row.consent_updated_at = now
            row.updated_at = now
            db.execute(
                GmailMessageRecord.__table__.update()
                .where(GmailMessageRecord.connection_id == connection_id)
                .values(analysis_status="not_analyzed", analysis_result=None)
            )
        return self._public_connection(row)

    def analyze_message(self, install_id: str, connection_id: str, message_id: str) -> dict[str, Any]:
        """Fetch one message body after consent and analyze it through the shared pipeline."""
        if not isinstance(message_id, str) or re.fullmatch(r"[A-Za-z0-9_-]{1,128}", message_id) is None:
            raise EmailServiceError("gmail_message_not_found", 404)
        if not self.config.body_analysis_enabled:
            # Check before token refresh or any Gmail message request.
            raise EmailServiceError("gmail_body_analysis_disabled", 503)
        def authorized_connection(db: Session, *, lock: bool = False) -> GmailConnection:
            query = select(GmailConnection).where(
                GmailConnection.id == connection_id, GmailConnection.install_id == install_id,
                GmailConnection.status == "connected",
            )
            connection = db.scalar(query.with_for_update() if lock else query)
            if connection is None:
                raise EmailServiceError("gmail_connection_not_found", 404)
            if not connection.full_content_consent:
                raise EmailServiceError("gmail_full_content_consent_required", 403)
            return connection

        record_query = select(GmailMessageRecord).where(
            GmailMessageRecord.connection_id == connection_id, GmailMessageRecord.gmail_message_id == message_id,
        )

        def check_consent() -> None:
            with self.sessions() as db:
                authorized_connection(db)
                if db.scalar(record_query) is None:
                    raise EmailServiceError("gmail_message_not_found", 404)

        with self.sessions.begin() as db:
            connection = authorized_connection(db, lock=True)
            record = db.scalar(record_query.with_for_update())
            if record is None:
                raise EmailServiceError("gmail_message_not_found", 404)
            if self.analysis_service is None:
                raise EmailServiceError("email_analysis_unavailable", 503)
            # A failed retry must not redisplay a prior prediction when the list is reloaded.
            record.analysis_result = None
            record.analysis_status = "not_analyzed"
            record.completeness = "metadata_only"
            allow_cloud_ai = connection.cloud_analysis_consent
            allow_external_url_intel = connection.external_url_analysis_consent

        try:
            access_token = self._refresh_access_token(connection_id)
            message, mime_status = self.gmail.message_text(access_token, message_id, check_consent=check_consent)
            extracted = extract_message(message)
            # Re-read revocable consent after Gmail retrieval, before any Gemini or URL
            # provider call. This prevents an in-flight body fetch from carrying stale
            # sharing permissions into downstream analysis.
            with self.sessions() as db:
                current = authorized_connection(db)
                if db.scalar(record_query) is None:
                    raise EmailServiceError("gmail_message_not_found", 404)
                # New grants apply only to the next explicit Analyze action.
                allow_cloud_ai = allow_cloud_ai and current.cloud_analysis_consent
                allow_external_url_intel = allow_external_url_intel and current.external_url_analysis_consent
                sharing = (current.cloud_analysis_consent, current.external_url_analysis_consent)
            result = None
            if mime_status == "ready" and extracted.get("mime_status") != "ready":
                mime_status = extracted["mime_status"]
            status = mime_status if mime_status != "ready" else "no_body"
            completeness = "metadata_only" if mime_status != "ready" else "partial_text"
            if mime_status == "ready" and extracted["body"]:
                try:
                    result = self.analysis_service.analyze_email(
                        sender=extracted["sender"], subject=extracted["subject"], body=extracted["body"],
                        allow_cloud_ai=allow_cloud_ai,
                        allow_external_url_intel=allow_external_url_intel,
                    )
                    status = "completed"
                    completeness = "partial_text_truncated" if extracted.get("body_truncated") else "full_text"
                except AnalysisInputError as exc:
                    status = "content_too_long" if exc.code == "message_too_long" else "analysis_rejected"
                    completeness = "partial_text_truncated" if extracted.get("body_truncated") else "partial_text"

            internal_date = message.get("internalDate")
            received_at = None
            if isinstance(internal_date, str) and internal_date.isdigit():
                received_at = datetime.fromtimestamp(int(internal_date) / 1000, timezone.utc)
            now = datetime.fromtimestamp(self.clock(), timezone.utc)
            with self.sessions.begin() as db:
                current = authorized_connection(db, lock=True)
                if sharing != (current.cloud_analysis_consent, current.external_url_analysis_consent):
                    raise EmailServiceError("gmail_consent_changed", 409)
                record = db.scalar(record_query.with_for_update())
                if record is None:
                    raise EmailServiceError("gmail_message_not_found", 404)
                # A rejected preflight has no trusted envelope. Keep existing sync metadata
                # while clearing any previous verdict below.
                if message:
                    record.sender_ciphertext = self._encrypt_message_field(
                        connection_id, message_id, "sender", extracted["sender"][:512],
                    )
                    record.subject_ciphertext = self._encrypt_message_field(
                        connection_id, message_id, "subject", extracted["subject"][:998],
                    )
                    record.received_at = received_at
                record.completeness = completeness
                record.analysis_status = status
                record.analysis_result = result.model_dump(mode="json") if result is not None else None
                record.seen_at = now
            return {
                "id": message_id, "sender": extracted["sender"] or None,
                "subject": extracted["subject"] or None,
                "received_at": received_at.isoformat() if received_at else None,
                "completeness": completeness, "analysis_status": status,
                "analysis_result": result.model_dump(mode="json") if result is not None else None,
            }
        except GmailApiError as exc:
            self._set_error(connection_id, exc.code, reauth=exc.code == "google_reauth_required" or exc.status_code == 401)
            raise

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
            row.full_content_consent = False
            row.cloud_analysis_consent = False
            row.external_url_analysis_consent = False
            row.updated_at = datetime.fromtimestamp(self.clock(), timezone.utc)
            row.disconnected_at = row.updated_at
            db.execute(delete(GmailMessageRecord).where(GmailMessageRecord.connection_id == connection_id))
            db.execute(delete(GmailWebhookEvent).where(GmailWebhookEvent.connection_id == connection_id))
        try:
            self.oauth.revoke(token)
        except GmailApiError:
            return "revocation_pending"
        with self.sessions.begin() as db:
            row = db.get(GmailConnection, connection_id, with_for_update=True)
            if row is not None and row.install_id == install_id and row.status == "revocation_pending":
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
                        initial: bool = False, initial_cursor: Optional[str] = None) -> dict[str, int]:
        with self.sessions.begin() as db:
            row = db.scalar(select(GmailConnection).where(GmailConnection.id == connection_id).with_for_update())
            if row is None or row.status != "connected":
                raise EmailServiceError("gmail_connection_not_found", 404)
            row.sync_status = "syncing"
            cursor, initial_page_token, history_page_token = row.history_cursor, row.initial_page_token, row.history_page_token

        try:
            if known_access_token:
                access_token = known_access_token
            else:
                access_token = self._refresh_access_token(connection_id)
            if initial_page_token or (initial and initial_cursor and not cursor):
                message_ids, next_initial_page_token = self.gmail.list_inbox(
                    access_token, self.config.max_messages_per_sync, initial_page_token,
                )
                next_cursor = cursor or initial_cursor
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
                if not isinstance(next_cursor, str) or not re.fullmatch(r"[1-9][0-9]{0,19}", next_cursor):
                    raise GmailApiError(502, "gmail_invalid_profile")
                message_ids, next_initial_page_token = self.gmail.list_inbox(access_token, self.config.max_messages_per_sync)
                next_history_page_token = None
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
                    if existing is not None:
                        continue
                # Inbox synchronization is metadata-only even after content consent. Full
                # content is fetched only by the explicit per-message analyze action.
                try:
                    message = self.gmail.message_metadata(access_token, message_id)
                except GmailApiError as exc:
                    # A message can be removed between the list and metadata reads.
                    if exc.status_code == 404:
                        continue
                    raise
                extracted = extract_message(message)
                internal_date = message.get("internalDate")
                received_at = None
                if isinstance(internal_date, str) and internal_date.isdigit():
                    received_at = datetime.fromtimestamp(int(internal_date) / 1000, timezone.utc)
                now = datetime.fromtimestamp(self.clock(), timezone.utc)
                with self.sessions.begin() as db:
                    current_status = db.scalar(select(GmailConnection.status).where(
                        GmailConnection.id == connection_id).with_for_update())
                    if current_status != "connected":
                        raise EmailServiceError("gmail_connection_not_found", 404)
                    record = db.scalar(select(GmailMessageRecord).where(
                        GmailMessageRecord.connection_id == connection_id,
                        GmailMessageRecord.gmail_message_id == message_id,
                    ).with_for_update())
                    if record is not None:
                        continue
                    record = GmailMessageRecord(connection_id=connection_id, gmail_message_id=message_id, seen_at=now)
                    db.add(record)
                    record.sender_ciphertext = self._encrypt_message_field(connection_id, message_id, "sender", extracted["sender"][:512])
                    record.subject_ciphertext = self._encrypt_message_field(connection_id, message_id, "subject", extracted["subject"][:998])
                    record.received_at = received_at
                    record.completeness = "metadata_only"
                    record.analysis_status = "not_analyzed"
                    record.analysis_result = None
                    record.seen_at = now
                count += 1
            now = datetime.fromtimestamp(self.clock(), timezone.utc)
            with self.sessions.begin() as db:
                row = db.scalar(select(GmailConnection).where(GmailConnection.id == connection_id).with_for_update())
                if row is not None and row.status == "connected":
                    # Another sync may have finished while this request was in flight.
                    if (row.history_cursor, row.initial_page_token, row.history_page_token) != (
                            cursor, initial_page_token, history_page_token):
                        return {"processed": count, "metadata_only": count}
                    row.history_cursor = next_cursor or row.history_cursor
                    row.initial_page_token = next_initial_page_token
                    row.history_page_token = next_history_page_token
                    row.last_synced_at = now
                    row.sync_status = "partial" if next_initial_page_token or next_history_page_token else "metadata_only"
                    row.last_error_code = None
                    row.updated_at = now
            return {"processed": count, "metadata_only": count}
        except GmailApiError as exc:
            if exc.code == "gmail_history_expired" and not initial:
                with self.sessions.begin() as db:
                    row = db.scalar(select(GmailConnection).where(GmailConnection.id == connection_id).with_for_update())
                    if (row is not None and row.status == "connected"
                            and (row.history_cursor, row.initial_page_token, row.history_page_token)
                            == (cursor, initial_page_token, history_page_token)):
                        row.history_cursor = None
                        row.initial_page_token = None
                        row.history_page_token = None
                        row.sync_status = "pending"
                        row.last_error_code = None
                return self.sync_connection(connection_id, initial=True)
            self._set_error(connection_id, exc.code, reauth=exc.code == "google_reauth_required" or exc.status_code == 401)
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
                if event.status in {"processed", "ignored"}:
                    return False
                if event.status == "processing" and _as_utc(event.received_at) > now - timedelta(minutes=5):
                    raise EmailServiceError("webhook_processing_in_progress", 503)
            if event is None:
                event = GmailWebhookEvent(pubsub_message_id=message_id, received_at=now,
                                          history_id=history_id, status="processing")
                db.add(event)
            else:
                event.status, event.received_at = "processing", now
                event.history_id = history_id
            connections = db.scalars(select(GmailConnection).where(
                GmailConnection.account_email_fingerprint == self.cipher.fingerprint(account_email, purpose="gmail-account"),
                GmailConnection.status == "connected",
            ).order_by(GmailConnection.id)).all()
            if not connections:
                event.status, event.processed_at = "ignored", now
                return True
            # A Google mailbox can be connected under multiple AgisNet installs. Gmail push
            # notifications are account-scoped, so reconcile every tenant connection.
            event.connection_id = connections[0].id
            connection_ids = [connection.id for connection in connections]
        try:
            for connection_id in connection_ids:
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
        return self.renew_due_watches_report(margin_hours=margin_hours)["renewed"]

    def renew_due_watches_report(self, *, margin_hours: int = 24) -> dict[str, int]:
        now = datetime.fromtimestamp(self.clock(), timezone.utc)
        due_before = now + timedelta(hours=margin_hours)
        with self.sessions() as db:
            ids = db.scalars(select(GmailConnection.id).where(
                GmailConnection.status == "connected",
                (GmailConnection.watch_expiration_at.is_(None)) | (GmailConnection.watch_expiration_at <= due_before),
            )).all()
        renewed = failed = 0
        for connection_id in ids:
            try:
                access_token = self._access_token(connection_id)
                self._start_watch(connection_id, access_token)
                renewed += 1
            except (GmailApiError, EmailServiceError) as exc:
                failed += 1
                code = exc.code
                reauth = isinstance(exc, GmailApiError) and (
                    exc.code == "google_reauth_required" or exc.status_code == 401
                )
                self._set_error(connection_id, code, reauth=reauth)
        return {"renewed": renewed, "failed": failed}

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

    def _refresh_access_token(self, connection_id: str) -> str:
        """Refresh under the connection row lock and persist a rotated refresh token if Google returns one."""
        with self.sessions.begin() as db:
            row = db.scalar(select(GmailConnection).where(
                GmailConnection.id == connection_id, GmailConnection.status == "connected",
            ).with_for_update())
            if row is None:
                raise EmailServiceError("gmail_connection_not_found", 404)
            refresh = self.cipher.decrypt(
                row.refresh_token_ciphertext,
                associated_data=f"gmail-connection:{connection_id}:refresh-token",
            )
            response = self.oauth.refresh(refresh)
            access_token = response.get("access_token")
            if not isinstance(access_token, str) or not access_token.strip():
                raise GmailApiError(502, "google_invalid_token_response")
            rotated_refresh = response.get("refresh_token")
            if rotated_refresh is not None:
                if not isinstance(rotated_refresh, str) or not rotated_refresh:
                    raise GmailApiError(502, "google_invalid_token_response")
                row.refresh_token_ciphertext = self.cipher.encrypt(
                    rotated_refresh,
                    associated_data=f"gmail-connection:{connection_id}:refresh-token",
                )
                row.updated_at = datetime.fromtimestamp(self.clock(), timezone.utc)
            return access_token

    def _access_token(self, connection_id: str) -> str:
        return self._refresh_access_token(connection_id)

    def _start_watch(self, connection_id: str, access_token: str) -> str:
        result = self.gmail.start_watch(access_token, self.config.pubsub_topic)
        history_id, expiration = result.get("historyId"), result.get("expiration")
        if (not isinstance(history_id, str) or not re.fullmatch(r"[1-9][0-9]{0,19}", history_id)
                or not isinstance(expiration, str) or not re.fullmatch(r"[0-9]{1,14}", expiration)
                or int(expiration) <= self.clock() * 1000):
            raise GmailApiError(502, "gmail_invalid_watch_response")
        now = datetime.fromtimestamp(self.clock(), timezone.utc)
        with self.sessions.begin() as db:
            row = db.scalar(select(GmailConnection).where(GmailConnection.id == connection_id).with_for_update())
            if row is not None and row.status == "connected":
                row.watch_expiration_at = datetime.fromtimestamp(int(expiration) / 1000, timezone.utc)
                row.updated_at = now
                row.last_error_code = None
        # Only a successful first inbox page may establish a sync cursor. Renewal
        # after a failed initial read must leave that inbox scan pending.
        return history_id

    def _set_error(self, connection_id: str, code: str, *, reauth: bool = False) -> None:
        now = datetime.fromtimestamp(self.clock(), timezone.utc)
        with self.sessions.begin() as db:
            row = db.get(GmailConnection, connection_id)
            if row is not None and row.status == "connected":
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
            "full_content_consent": row.full_content_consent,
            "cloud_analysis_consent": row.cloud_analysis_consent,
            "external_url_analysis_consent": row.external_url_analysis_consent,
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


def _push_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate field")
    return result


def decode_pubsub_envelope(raw: bytes, subscription: Optional[str]) -> dict[str, Any]:
    try:
        body = json.loads(raw.decode("utf-8"), object_pairs_hook=_push_object)
    except (ValueError, RecursionError):
        raise EmailServiceError("pubsub_payload_invalid", 400) from None
    if not isinstance(body, dict):
        raise EmailServiceError("pubsub_payload_invalid", 400)
    if subscription and body.get("subscription") != subscription:
        raise EmailServiceError("webhook_unauthorized", 401)
    return body


def parse_pubsub_push(body: dict[str, Any]) -> tuple[str, str, str]:
    message = body.get("message") if isinstance(body, dict) else None
    if not isinstance(message, dict):
        raise EmailServiceError("pubsub_payload_invalid", 400)
    message_id, encoded = message.get("messageId"), message.get("data")
    if (not isinstance(message_id, str) or not message_id.strip() or len(message_id) > 256
            or message.get("message_id", message_id) != message_id
            or not isinstance(encoded, str) or len(encoded) > 8192):
        raise EmailServiceError("pubsub_payload_invalid", 400)
    try:
        decoded = base64.b64decode(encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True)
        payload = json.loads(decoded.decode("utf-8"), object_pairs_hook=_push_object)
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        raise EmailServiceError("pubsub_payload_invalid", 400) from None
    if not isinstance(payload, dict):
        raise EmailServiceError("pubsub_payload_invalid", 400)
    email, history_id = payload.get("emailAddress"), payload.get("historyId")
    if type(history_id) is int:
        history_id = str(history_id)
    if (not isinstance(email, str) or len(email) > 320 or not re.fullmatch(r"[^\s@]+@[^\s@]+", email)
            or not isinstance(history_id, str) or not re.fullmatch(r"[1-9][0-9]{0,19}", history_id)):
        raise EmailServiceError("pubsub_payload_invalid", 400)
    return message_id, email.lower(), history_id
