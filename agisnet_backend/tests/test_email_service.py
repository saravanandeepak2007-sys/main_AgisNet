import base64
import json
import logging
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from agisnet.email.crypto import EmailTokenCipher
from agisnet.email.google_client import GMAIL_SCOPE, GmailApiClient, GmailApiError, extract_message
from agisnet.email.models import Base, GmailConnection, GmailMessageRecord, GmailOAuthState, GmailWebhookEvent
from agisnet.email.service import EmailServiceConfig, EmailServiceError, GmailEmailService, parse_pubsub_push
from agisnet.core.settings import Settings
from agisnet.orchestrator import AnalysisService


def _b64(value: str) -> str:
    return base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")


class FakeGoogleTransport:
    def __init__(self):
        self.calls = []
        self.fail_revoke = False
        self.history_ids = []
        self.history_expired = False

    def request(self, method, url, *, headers=(), form=None, timeout=10.0):
        self.calls.append((method, url, dict(headers), dict(form or {})))
        path = urlsplit(url).path
        if url.endswith("/token"):
            if form and form.get("grant_type") == "authorization_code":
                body = {"access_token": "synthetic-access", "refresh_token": "synthetic-refresh",
                        "scope": GMAIL_SCOPE, "expires_in": 3600}
            else:
                body = {"access_token": "synthetic-access", "scope": GMAIL_SCOPE, "expires_in": 3600}
            return 200, {}, json.dumps(body).encode()
        if url.endswith("/revoke"):
            return (503 if self.fail_revoke else 200), {}, b"{}"
        if path.endswith("/users/me/profile"):
            return 200, {}, b'{"emailAddress":"synthetic@example.test","historyId":"100"}'
        if path.endswith("/users/me/watch"):
            return 200, {}, b'{"historyId":"101","expiration":"4102444800000"}'
        if path.endswith("/users/me/messages") and "?" in url:
            return 200, {}, b'{"messages":[{"id":"synthetic-message-1"}]}'
        if path.endswith("/users/me/history"):
            if self.history_expired:
                return 404, {}, b'{"error":{"message":"synthetic expired cursor"}}'
            return 200, {}, b'{"historyId":"102","history":[{"messagesAdded":[{"message":{"id":"synthetic-message-1"}}]}]}'
        if path.endswith("/users/me/messages/synthetic-message-1"):
            payload = {"id": "synthetic-message-1", "internalDate": "1766275200000", "payload": {
                "mimeType": "multipart/mixed",
                "headers": [
                    {"name": "From", "value": "Synthetic Sender <sender@example.test>"},
                    {"name": "Subject", "value": "Synthetic email"},
                    {"name": "Date", "value": "Sun, 21 Dec 2025 00:00:00 +0000"},
                ],
                "parts": [
                    {"mimeType": "text/plain", "body": {"data": _b64("Synthetic email asks for an OTP at https://example.test")}},
                    {"mimeType": "application/pdf", "filename": "synthetic.pdf", "body": {"data": _b64("not fetched")}},
                ],
            }}
            return 200, {}, json.dumps(payload).encode()
        raise AssertionError(f"Unexpected mocked Google request: {method} {url}")


@pytest.fixture
def email_service():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    sessions = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    transport = FakeGoogleTransport()
    service = GmailEmailService(
        sessions, EmailTokenCipher(EmailTokenCipher.generate_key()),
        EmailServiceConfig("synthetic-client-id", "synthetic-client-secret", "https://agisnet.example.test/v1/email/oauth/callback",
                           "projects/test-project/topics/agisnet-test", 20, 30),
        transport=transport,
        analysis_service=AnalysisService(clients=[]),
        clock=lambda: 1_766_275_200.0,
    )
    return service, sessions, transport


def test_oauth_state_is_pkce_bound_hashed_and_one_time(email_service):
    service, sessions, transport = email_service
    authorization_url = service.start_oauth("A" * 22)
    params = parse_qs(urlsplit(authorization_url).query)
    assert params["scope"] == [GMAIL_SCOPE]
    assert params["code_challenge_method"] == ["S256"]
    assert params["access_type"] == ["offline"]
    assert "synthetic-client-secret" not in authorization_url
    state = params["state"][0]
    state_hash = __import__("hashlib").sha256(state.encode()).digest()
    with sessions() as db:
        saved = db.get(GmailOAuthState, state_hash)
        assert saved is not None
        assert state.encode() not in saved.state_hash
        assert b"synthetic" not in saved.code_verifier_ciphertext

    connection_id = service.complete_oauth(state=state, code="synthetic-code")
    assert service.list_connections("A" * 22)[0]["id"] == connection_id
    assert service.list_connections("A" * 22)[0]["cloud_analysis_consent"] is False
    with pytest.raises(EmailServiceError, match="state_invalid_or_expired"):
        service.complete_oauth(state=state, code="synthetic-code")
    with sessions() as db:
        row = db.get(GmailConnection, connection_id)
        assert row is not None
        assert b"synthetic-refresh" not in row.refresh_token_ciphertext
        assert b"synthetic@example.test" not in row.account_email_ciphertext
        assert row.history_cursor == "101"
        assert db.scalar(select(GmailMessageRecord)).analysis_status == "not_consented"


def test_expired_oauth_state_is_rejected(email_service):
    service, sessions, _ = email_service
    state = parse_qs(urlsplit(service.start_oauth("I" * 22)).query)["state"][0]
    state_hash = __import__("hashlib").sha256(state.encode()).digest()
    with sessions.begin() as db:
        saved = db.get(GmailOAuthState, state_hash)
        assert saved is not None
        saved.expires_at = datetime.fromtimestamp(1_766_275_199, timezone.utc)
    with pytest.raises(EmailServiceError, match="state_invalid_or_expired"):
        service.complete_oauth(state=state, code="synthetic-code")


def test_config_rejects_unallowlisted_oauth_redirect_uri():
    from agisnet.email.service import config_from_settings

    with pytest.raises(ValueError, match="not an allowed callback"):
        config_from_settings(Settings(
            env="test",
            database_url="sqlite:///synthetic.db",
            email_token_encryption_key=EmailTokenCipher.generate_key(),
            google_oauth_client_id="synthetic-client-id",
            google_oauth_client_secret="synthetic-client-secret",
            google_oauth_redirect_uri="https://attacker.example.test/v1/email/oauth/callback",
            google_pubsub_topic="projects/synthetic/topics/test",
            google_pubsub_audience="https://agisnet.example.test/v1/email/webhooks/gmail",
            google_pubsub_service_account="agisnet@test-project.iam.gserviceaccount.com",
            email_webhook_public_url="https://agisnet.example.test/v1/email/webhooks/gmail",
        ))


def test_sync_is_metadata_only_without_separate_cloud_consent_then_analyzes_synthetic_body(email_service):
    service, sessions, transport = email_service
    connection_id = service.complete_oauth(
        state=parse_qs(urlsplit(service.start_oauth("B" * 22)).query)["state"][0], code="synthetic-code",
    )
    with sessions() as db:
        initial = db.scalar(select(GmailMessageRecord).where(GmailMessageRecord.connection_id == connection_id))
        assert initial is not None
        assert initial.completeness == "metadata_only"
        assert initial.analysis_result is None
        assert b"Synthetic Sender" not in initial.sender_ciphertext
        assert b"Synthetic email" not in initial.subject_ciphertext
        assert not hasattr(initial, "body")
    assert not any("format=full" in call[1] for call in transport.calls)

    service.set_cloud_analysis_consent("B" * 22, connection_id, True)
    result = service.sync_connection(connection_id)
    assert result["processed"] == 1
    with sessions() as db:
        updated = db.scalar(select(GmailMessageRecord).where(GmailMessageRecord.connection_id == connection_id))
        assert updated is not None
        assert updated.completeness == "partial_text"
        assert updated.analysis_status == "completed"
        assert updated.analysis_result is not None
    assert any("format=full" in call[1] for call in transport.calls)
    assert not any("attachments" in call[1] for call in transport.calls)
    assert service.list_messages("B" * 22, connection_id)[0]["analysis_result"] is not None


def test_pubsub_event_is_deduplicated_and_disconnect_revokes(email_service):
    service, sessions, transport = email_service
    install = "C" * 22
    connection_id = service.complete_oauth(
        state=parse_qs(urlsplit(service.start_oauth(install)).query)["state"][0], code="synthetic-code",
    )
    assert service.process_pubsub_event("synthetic-pubsub-id", "synthetic@example.test", "102") is True
    assert service.process_pubsub_event("synthetic-pubsub-id", "synthetic@example.test", "102") is False
    with sessions() as db:
        assert len(db.scalars(select(GmailWebhookEvent)).all()) == 1
        assert db.scalar(select(GmailWebhookEvent)).status == "processed"
    assert service.disconnect(install, connection_id) == "disconnected"
    assert service.list_connections(install) == []
    with pytest.raises(EmailServiceError, match="gmail_connection_not_found"):
        service.sync_connection(connection_id)
    assert any(call[0] == "POST" and call[1].endswith("/revoke") for call in transport.calls)


def test_failed_remote_revocation_keeps_retryable_revocation_state(email_service):
    service, sessions, transport = email_service
    install = "D" * 22
    connection_id = service.complete_oauth(
        state=parse_qs(urlsplit(service.start_oauth(install)).query)["state"][0], code="synthetic-code",
    )
    transport.fail_revoke = True
    assert service.disconnect(install, connection_id) == "revocation_pending"
    with sessions() as db:
        row = db.get(GmailConnection, connection_id)
        assert row is not None and row.status == "revocation_pending"
        assert row.cloud_analysis_consent is False
    transport.fail_revoke = False
    assert service.retry_pending_revocations() == 1
    with sessions() as db:
        assert db.get(GmailConnection, connection_id) is None


def test_pubsub_payload_validation_and_email_extraction_skips_attachment():
    message_id, account, history_id = parse_pubsub_push({"message": {
        "messageId": "synthetic-event", "data": _b64(json.dumps({"emailAddress": "SYNTHETIC@example.test", "historyId": "123"})),
    }})
    assert (message_id, account, history_id) == ("synthetic-event", "synthetic@example.test", "123")
    with pytest.raises(EmailServiceError, match="pubsub_payload_invalid"):
        parse_pubsub_push({"message": {"messageId": "x", "data": "not-base64!"}})

    value = extract_message({"payload": {"mimeType": "multipart/mixed", "parts": [
        {"mimeType": "text/plain", "body": {"data": _b64("safe synthetic body")}},
        {"mimeType": "application/pdf", "filename": "synthetic.pdf", "body": {"data": _b64("secret fixture")}},
    ]}})
    assert value["body"] == "safe synthetic body"
    assert "secret fixture" not in value["body"]


def test_initial_inbox_page_token_is_carried_forward_without_skipping_messages():
    class PagedTransport:
        def __init__(self):
            self.urls = []

        def request(self, method, url, *, headers=(), form=None, timeout=10.0):
            self.urls.append(url)
            if "pageToken=next-page" in url:
                return 200, {}, b'{"messages":[{"id":"synthetic-message-2"}]}'
            return 200, {}, b'{"messages":[{"id":"synthetic-message-1"}],"nextPageToken":"next-page"}'

    transport = PagedTransport()
    client = GmailApiClient(transport)
    first_ids, page_token = client.list_inbox("synthetic-access", 1)
    next_ids, next_token = client.list_inbox("synthetic-access", 1, page_token)
    assert first_ids == ["synthetic-message-1"]
    assert page_token == "next-page"
    assert next_ids == ["synthetic-message-2"]
    assert next_token is None


def test_history_page_token_is_carried_until_the_cursor_can_advance():
    class PagedHistoryTransport:
        def request(self, method, url, *, headers=(), form=None, timeout=10.0):
            if "pageToken=history-next" in url:
                return 200, {}, b'{"historyId":"202","history":[{"messagesAdded":[{"message":{"id":"synthetic-message-2"}}]}]}'
            return 200, {}, b'{"historyId":"201","nextPageToken":"history-next","history":[{"messagesAdded":[{"message":{"id":"synthetic-message-1"}}]}]}'

    client = GmailApiClient(PagedHistoryTransport())
    first_ids, first_cursor, page_token = client.history("synthetic-access", "200", 1)
    next_ids, next_cursor, next_page_token = client.history("synthetic-access", "200", 1, page_token)
    assert first_ids == ["synthetic-message-1"] and first_cursor == "201"
    assert page_token == "history-next"
    assert next_ids == ["synthetic-message-2"] and next_cursor == "202"
    assert next_page_token is None


def test_gmail_api_retries_rate_limited_response_without_logging_token(monkeypatch):
    class RateLimitedTransport:
        def __init__(self):
            self.calls = 0
            self.auth_values = []

        def request(self, method, url, *, headers=(), form=None, timeout=10.0):
            self.calls += 1
            self.auth_values.append(dict(headers).get("Authorization"))
            if self.calls == 1:
                return 429, {"Retry-After": "0"}, b'{"error":"synthetic rate limit"}'
            return 200, {}, b'{"emailAddress":"synthetic@example.test","historyId":"123"}'

    monkeypatch.setattr("agisnet.email.google_client.time.sleep", lambda _: None)
    transport = RateLimitedTransport()
    assert GmailApiClient(transport).profile("synthetic-access-token")["historyId"] == "123"
    assert transport.calls == 2
    assert transport.auth_values == ["Bearer synthetic-access-token"] * 2


def test_expired_history_cursor_recovers_with_a_new_initial_scan(email_service):
    service, sessions, transport = email_service
    connection_id = service.complete_oauth(
        state=parse_qs(urlsplit(service.start_oauth("G" * 22)).query)["state"][0], code="synthetic-code",
    )
    transport.history_expired = True
    service.sync_connection(connection_id)
    with sessions() as db:
        row = db.get(GmailConnection, connection_id)
        assert row is not None
        assert row.history_cursor == "100"
        assert row.last_error_code is None
        assert row.sync_status == "metadata_only"
    assert sum("/users/me/profile" in call[1] for call in transport.calls) >= 2


def test_retention_cleanup_removes_old_message_metadata(email_service):
    service, sessions, _ = email_service
    connection_id = service.complete_oauth(
        state=parse_qs(urlsplit(service.start_oauth("H" * 22)).query)["state"][0], code="synthetic-code",
    )
    with sessions.begin() as db:
        row = db.scalar(select(GmailMessageRecord).where(GmailMessageRecord.connection_id == connection_id))
        assert row is not None
        row.seen_at = datetime.fromtimestamp(1_766_275_200 - (31 * 86400), timezone.utc)
    assert service.purge_expired_local_data()["messages"] == 1
    with sessions() as db:
        assert db.scalar(select(GmailMessageRecord).where(GmailMessageRecord.connection_id == connection_id)) is None


def test_user_data_deletion_removes_connections_messages_states_and_webhook_events(email_service):
    service, sessions, _ = email_service
    owner = "J" * 22
    state = parse_qs(urlsplit(service.start_oauth(owner)).query)["state"][0]
    connection_id = service.complete_oauth(state=state, code="synthetic-code")
    service.process_pubsub_event("synthetic-delete-event", "synthetic@example.test", "102")
    assert service.delete_all_user_data(owner) == {"connections_removed": 1, "revocations_pending": 0}
    with sessions() as db:
        assert db.get(GmailConnection, connection_id) is None
        assert db.scalars(select(GmailMessageRecord)).all() == []
        assert db.scalars(select(GmailOAuthState)).all() == []
        assert db.scalars(select(GmailWebhookEvent)).all() == []


def test_watch_renewal_and_periodic_history_reconciliation_recover_missed_pushes(email_service):
    service, sessions, transport = email_service
    connection_id = service.complete_oauth(
        state=parse_qs(urlsplit(service.start_oauth("K" * 22)).query)["state"][0], code="synthetic-code",
    )
    with sessions.begin() as db:
        row = db.get(GmailConnection, connection_id)
        assert row is not None
        row.watch_expiration_at = datetime.fromtimestamp(1_766_275_200 - 1, timezone.utc)
    before = len(transport.calls)
    assert service.renew_due_watches() == 1
    assert any(call[1].endswith("/users/me/watch") for call in transport.calls[before:])
    before = len(transport.calls)
    assert service.sync_all_connected() == {"succeeded": 1, "failed": 0}
    assert any("/users/me/history" in call[1] for call in transport.calls[before:])


def test_oauth_and_cloud_analysis_flow_never_logs_tokens_or_message_content(email_service, caplog):
    caplog.set_level(logging.DEBUG)
    service, _, _ = email_service
    owner = "L" * 22
    connection_id = service.complete_oauth(
        state=parse_qs(urlsplit(service.start_oauth(owner)).query)["state"][0], code="synthetic-code",
    )
    service.set_cloud_analysis_consent(owner, connection_id, True)
    service.sync_connection(connection_id)
    blocked_values = (
        "synthetic-code", "synthetic-access", "synthetic-refresh", "Synthetic Sender",
        "Synthetic email", "Synthetic email asks for an OTP", "sender@example.test",
    )
    assert all(value not in caplog.text for value in blocked_values)
