import base64
import asyncio
import json
from urllib.parse import parse_qs, urlsplit

from fastapi import FastAPI
import httpx

from agisnet.api.auth import TokenClaims
from agisnet.api.app import create_gmail_router
from test_email_service import email_service


def request(app, method, path, **kwargs):
    async def send():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            return await client.request(method, path, **kwargs)
    return asyncio.run(send())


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

    response = request(app, "POST", "/v1/email/oauth/start", headers=headers, json={"consent": True})
    assert response.status_code == 200
    authorization_url = response.json()["authorization_url"]
    assert urlsplit(authorization_url).hostname == "accounts.google.com"
    assert "synthetic-client-secret" not in response.text

    invalid = request(app, "GET", "/v1/email/oauth/callback?state=wrong&code=synthetic")
    assert invalid.status_code == 400
    assert "synthetic" not in invalid.text


def test_pubsub_webhook_rejects_missing_token_and_accepts_verified_synthetic_event(email_service, monkeypatch):
    service, _, _ = email_service
    state = parse_qs(urlsplit(service.start_oauth("F" * 22)).query)["state"][0]
    service.complete_oauth(state=state, code="synthetic-code")

    app = FastAPI()
    app.include_router(create_gmail_router(
        service,
        lambda request: TokenClaims("F" * 22, 4_000_000_000),
        pubsub_audience="https://agisnet.example.test/v1/email/webhooks/gmail",
        pubsub_service_account="agisnet-pubsub@test-project.iam.gserviceaccount.com",
    ))
    payload = base64.urlsafe_b64encode(json.dumps({
        "emailAddress": "synthetic@example.test", "historyId": "102",
    }).encode()).decode().rstrip("=")
    body = {"message": {"messageId": "synthetic-webhook", "data": payload}}

    assert request(app, "POST", "/v1/email/webhooks/gmail", json=body).status_code == 401

    from google.oauth2 import id_token
    def reject_token(*args, **kwargs):
        raise ValueError("synthetic invalid signature")
    monkeypatch.setattr(id_token, "verify_oauth2_token", reject_token)
    assert request(app, "POST", "/v1/email/webhooks/gmail", json=body,
                   headers={"Authorization": "Bearer invalid-synthetic-token"}).status_code == 401

    claims = {"email": "agisnet-pubsub@test-project.iam.gserviceaccount.com", "email_verified": True}
    monkeypatch.setattr(id_token, "verify_oauth2_token", lambda token, request, audience: dict(claims))
    claims.update(email="attacker@example.test")
    rejected_identity = request(app, "POST", "/v1/email/webhooks/gmail", json=body,
                                headers={"Authorization": "Bearer synthetic-oidc-token"})
    assert rejected_identity.status_code == 401
    claims.update(email="agisnet-pubsub@test-project.iam.gserviceaccount.com", email_verified=False)
    rejected_unverified = request(app, "POST", "/v1/email/webhooks/gmail", json=body,
                                  headers={"Authorization": "Bearer synthetic-oidc-token"})
    assert rejected_unverified.status_code == 401
    claims["email_verified"] = True
    accepted = request(app, "POST", "/v1/email/webhooks/gmail", json=body,
                           headers={"Authorization": "Bearer synthetic-oidc-token"})
    assert accepted.status_code == 200
    assert accepted.json() == {"accepted": True}
    duplicate = request(app, "POST", "/v1/email/webhooks/gmail", json=body,
                            headers={"Authorization": "Bearer synthetic-oidc-token"})
    assert duplicate.status_code == 200
    assert duplicate.json() == {"accepted": False}
