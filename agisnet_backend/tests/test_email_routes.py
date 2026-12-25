import base64
import asyncio
import json
import sys
from types import ModuleType
from urllib.parse import parse_qs, urlsplit

from fastapi import FastAPI
import httpx

from agisnet.api.auth import TokenClaims
from agisnet.api.app import create_app, create_gmail_router
from test_email_service import email_service
from step7_helpers import bearer, make_settings


def request(app, method, path, **kwargs):
    async def send():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            return await client.request(method, path, **kwargs)
    return asyncio.run(send())


def test_empty_staging_configuration_cannot_report_gmail_ready():
    app = create_app(make_settings(env="staging"))
    assert request(app, "GET", "/health").status_code == 200
    response = request(app, "GET", "/ready")
    assert response.status_code == 503
    assert response.json()["reason"] == "gmail_not_configured"


def test_gmail_routes_report_disabled_configuration_without_weakening_authentication():
    app = create_app(make_settings())

    unauthenticated = request(app, "GET", "/v1/email/connections")
    assert unauthenticated.status_code == 401
    assert unauthenticated.json()["error"]["code"] == "unauthorized"

    connections = request(app, "GET", "/v1/email/connections", headers=bearer())
    assert connections.status_code == 503
    assert connections.json()["error"]["code"] == "gmail_not_configured"

    oauth_start = request(app, "POST", "/v1/email/oauth/start", headers=bearer(), json={"consent": True})
    assert oauth_start.status_code == 503
    assert oauth_start.json()["error"]["code"] == "gmail_not_configured"

    callback = request(app, "GET", "/v1/email/oauth/callback")
    assert callback.status_code == 503
    assert "not configured" in callback.text


def test_gmail_routes_require_explicit_consent_and_keep_tokens_out_of_json(email_service):
    service, _, _ = email_service
    app = FastAPI()
    app.include_router(create_gmail_router(
        service,
        lambda request: TokenClaims("E" * 22, 4_000_000_000),
        pubsub_audience="https://agisnet.example.test/v1/email/webhooks/gmail",
        pubsub_service_account="agisnet-pubsub@test-project.iam.gserviceaccount.com",
    ))
    headers = {"Authorization": "Bearer synthetic-install-token"}
    denied = request(app, "POST", "/v1/email/oauth/start", headers=headers, json={"consent": False})
    assert denied.status_code == 422
    for implicit in ("true", "yes", 1):
        invalid = request(app, "POST", "/v1/email/oauth/start", headers=headers, json={"consent": implicit})
        assert invalid.status_code == 422
        for route in ("full-content", "cloud-analysis", "external-url-analysis"):
            path = f"/v1/email/connections/unused/{route}-consent"
            assert request(app, "PUT", path, headers=headers, json={"enabled": implicit}).status_code == 422

    response = request(app, "POST", "/v1/email/oauth/start", headers=headers, json={"consent": True})
    assert response.status_code == 200
    authorization_url = response.json()["authorization_url"]
    assert urlsplit(authorization_url).hostname == "accounts.google.com"
    assert "synthetic-client-secret" not in response.text
    state = parse_qs(urlsplit(authorization_url).query)["state"][0]
    for query in (f"state=other&state={state}&code=synthetic", f"state={state}&code=a&code=b"):
        assert request(app, "GET", "/v1/email/oauth/callback?" + query).status_code == 400
    # An ambiguous callback cannot consume the legitimate state.
    assert request(app, "GET", "/v1/email/oauth/callback", params={"state": state, "code": "synthetic"}).status_code == 200

    invalid = request(app, "GET", "/v1/email/oauth/callback?state=wrong&code=synthetic")
    assert invalid.status_code == 400
    assert "synthetic" not in invalid.text


def test_gmail_routes_separate_full_content_consent_and_per_message_analysis(email_service):
    service, _, transport = email_service
    owner = "E" * 22
    state = parse_qs(urlsplit(service.start_oauth(owner)).query)["state"][0]
    connection_id = service.complete_oauth(state=state, code="synthetic-code")
    app = FastAPI()
    app.include_router(create_gmail_router(
        service,
        lambda request: TokenClaims(owner, 4_000_000_000),
        pubsub_audience="https://agisnet.example.test/v1/email/webhooks/gmail",
        pubsub_service_account="agisnet-pubsub@test-project.iam.gserviceaccount.com",
    ))
    headers = {"Authorization": "Bearer synthetic-install-token"}
    path = f"/v1/email/connections/{connection_id}"

    denied = request(app, "POST", path + "/messages/synthetic-message-1/analyze", headers=headers)
    assert denied.status_code == 403
    assert denied.json()["detail"] == "gmail_full_content_consent_required"

    full_consent = request(app, "PUT", path + "/full-content-consent", headers=headers, json={"enabled": True})
    assert full_consent.status_code == 200
    assert full_consent.json()["full_content_consent"] is True
    assert full_consent.json()["cloud_analysis_consent"] is False
    assert full_consent.json()["external_url_analysis_consent"] is False
    url_consent = request(app, "PUT", path + "/external-url-analysis-consent", headers=headers, json={"enabled": True})
    assert url_consent.status_code == 200
    assert url_consent.json()["external_url_analysis_consent"] is True

    analyzed = request(app, "POST", path + "/messages/synthetic-message-1/analyze", headers=headers)
    assert analyzed.status_code == 200
    assert analyzed.json()["analysis_status"] == "completed"
    assert "body" not in analyzed.json()

    # A rejected re-analysis must also clear the previously persisted verdict.
    transport.message_override = {
        "id": "synthetic-message-1", "internalDate": "1766275200000",
        "payload": {"mimeType": "text/plain", "body": {"size": 1, "attachmentId": ""}},
    }
    rejected = request(app, "POST", path + "/messages/synthetic-message-1/analyze", headers=headers)
    assert rejected.status_code == 200
    assert rejected.json()["analysis_status"] == "mime_malformed"
    assert rejected.json()["analysis_result"] is None
    records = request(app, "GET", path + "/messages", headers=headers)
    assert records.status_code == 200
    assert records.json()["messages"][0]["analysis_result"] is None
    assert not any("/attachments/" in call[1] for call in transport.calls)


def test_pubsub_webhook_rejects_missing_token_and_accepts_verified_synthetic_event(email_service, monkeypatch):
    service, _, _ = email_service
    state = parse_qs(urlsplit(service.start_oauth("F" * 22)).query)["state"][0]
    service.complete_oauth(state=state, code="synthetic-code")

    app = FastAPI()
    app.include_router(create_gmail_router(
        service,
        lambda request: TokenClaims("F" * 22, 4_000_000_000),
        pubsub_subscription="projects/test-project/subscriptions/test",
        pubsub_audience="https://agisnet.example.test/v1/email/webhooks/gmail",
        pubsub_service_account="agisnet-pubsub@test-project.iam.gserviceaccount.com",
    ))
    payload = base64.urlsafe_b64encode(json.dumps({
        "emailAddress": "synthetic@example.test", "historyId": "102",
    }).encode()).decode().rstrip("=")
    body = {"message": {"messageId": "synthetic-webhook", "data": payload}}

    assert request(app, "POST", "/v1/email/webhooks/gmail", json=body).status_code == 401

    google = ModuleType("google")
    google.__path__ = []
    google_auth = ModuleType("google.auth")
    google_auth.__path__ = []
    transport_package = ModuleType("google.auth.transport")
    transport_package.__path__ = []
    requests_module = ModuleType("google.auth.transport.requests")
    requests_module.Request = lambda: object()
    oauth2_package = ModuleType("google.oauth2")
    oauth2_package.__path__ = []
    id_token = ModuleType("google.oauth2.id_token")
    google.auth = google_auth
    google_auth.transport = transport_package
    google.oauth2 = oauth2_package
    oauth2_package.id_token = id_token
    monkeypatch.setitem(sys.modules, "google", google)
    monkeypatch.setitem(sys.modules, "google.auth", google_auth)
    monkeypatch.setitem(sys.modules, "google.auth.transport", transport_package)
    monkeypatch.setitem(sys.modules, "google.auth.transport.requests", requests_module)
    monkeypatch.setitem(sys.modules, "google.oauth2", oauth2_package)
    monkeypatch.setitem(sys.modules, "google.oauth2.id_token", id_token)
    def reject_token(*args, **kwargs):
        raise ValueError("synthetic invalid signature")
    monkeypatch.setattr(id_token, "verify_oauth2_token", reject_token, raising=False)
    assert request(app, "POST", "/v1/email/webhooks/gmail", json=body,
                   headers={"Authorization": "Bearer invalid-synthetic-token"}).status_code == 401

    claims = {"email": "agisnet-pubsub@test-project.iam.gserviceaccount.com", "email_verified": True}
    monkeypatch.setattr(id_token, "verify_oauth2_token", lambda token, request, audience: dict(claims), raising=False)
    claims.update(email="attacker@example.test")
    rejected_identity = request(app, "POST", "/v1/email/webhooks/gmail", json=body,
                                headers={"Authorization": "Bearer synthetic-oidc-token"})
    assert rejected_identity.status_code == 401
    claims.update(email="agisnet-pubsub@test-project.iam.gserviceaccount.com", email_verified=False)
    rejected_unverified = request(app, "POST", "/v1/email/webhooks/gmail", json=body,
                                  headers={"Authorization": "Bearer synthetic-oidc-token"})
    assert rejected_unverified.status_code == 401
    claims["email_verified"] = True
    path = "/v1/email/webhooks/gmail"
    auth = {"Authorization": "Bearer synthetic-oidc-token"}
    assert request(app, "POST", path, json=body, headers=auth).status_code == 401
    body["subscription"] = "projects/test-project/subscriptions/wrong"
    assert request(app, "POST", path, json=body, headers=auth).status_code == 401
    body["subscription"] = "projects/test-project/subscriptions/test"
    assert request(app, "POST", path, headers=auth, content=b'{"message":{},"message":{}}').status_code == 400
    assert request(app, "POST", path, headers=list(auth.items()) * 2, json=body).status_code == 401
    conflict = {**body, "message": {**body["message"], "message_id": "different"}}
    assert request(app, "POST", path, headers=auth, json=conflict).status_code == 400
    malformed = request(app, "POST", "/v1/email/webhooks/gmail", content=b"not-json",
                        headers={"Authorization": "Bearer synthetic-oidc-token"})
    assert malformed.status_code == 400
    assert malformed.json()["detail"] == "pubsub_payload_invalid"
    accepted = request(app, "POST", "/v1/email/webhooks/gmail", json=body,
                           headers={"Authorization": "Bearer synthetic-oidc-token"})
    assert accepted.status_code == 200
    assert accepted.json() == {"accepted": True}
    duplicate = request(app, "POST", "/v1/email/webhooks/gmail", json=body,
                            headers={"Authorization": "Bearer synthetic-oidc-token"})
    assert duplicate.status_code == 200
    assert duplicate.json() == {"accepted": False}
