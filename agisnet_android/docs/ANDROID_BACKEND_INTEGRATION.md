# AgisNet Android Backend Integration

## Status

This document records the existing backend contract for Android development. It does not imply that Android authentication or a production connection is available. The backend remains a separate project and is not modified here.

## Endpoints

| Method | Path | Authentication | Purpose |
|---|---|---|---|
| GET | `/health` | None | Liveness; returns `{"status":"ok"}`. |
| GET | `/ready` | None | Readiness; returns `{"status":"ready"}` only when backend token authentication is configured; otherwise returns 503. |
| GET | `/v1/status` | Bearer token | API/contract versions, provider-configuration booleans, URL ML state, and current request limits. |
| POST | `/v1/analyze` | Bearer token | Analyze message text, including any URLs contained in that text. There is no separate URL-analysis endpoint. |

`/health` and `/ready` do not require authentication. Every `/v1` route does. Use `Content-Type: application/json` for analysis requests.

## Analysis request

```json
{
  "text": "Message text supplied by the user",
  "kind": "sms",
  "sender": null
}
```

| Field | Type | Requirement and behavior |
|---|---|---|
| `text` | string | Required; schema accepts 1–20,000 characters, but the effective server limit is `max_message_chars` from `/v1/status` (5,000 by default). Blank or effectively unreadable text returns `empty_message`. Over-limit text returns `message_too_long`; the client must not silently truncate it. |
| `kind` | string | Optional; `sms`, `email`, or `text`; defaults to `sms`. Other values are rejected. |
| `sender` | string or null | Optional; at most 64 characters. Used in memory for analysis and not stored. |

Requests are strict: unknown fields are rejected. The request body is capped by `max_request_bytes` (65,536 by default). The API accepts only these three fields.

## Successful analysis response

The response is the backend `AnalysisResult` contract. Clients must tolerate additive fields and unknown enum values.

| Field | Type | Notes |
|---|---|---|
| `contract_version` | string | Currently `"1.0"`. |
| `risk_score` | integer | 0–100; not a probability. Current bands: LOW 0–29, MEDIUM 30–64, HIGH 65–100. |
| `risk_level` | string | `low`, `medium`, or `high`. Render the level, not a locally recomputed substitute. |
| `confidence` | number | 0–1, independent of the risk score. |
| `confidence_level` | string | `low`, `medium`, or `high`. |
| `coverage` | object | `value`, `answered`, `failed`, `missing`, `not_applicable`, and `by_group`; describes checks that actually ran or could not run. |
| `primary_category` | string or null | One of `phishing`, `malicious_url`, `otp_scam`, `financial_fraud`, `impersonation`, `spam`. |
| `category_scores` | object | Risk scores by category. |
| `reasons` | array | Entries contain `code`, `severity`, `title`, `message`, and optional/null `source` and `category`. Use title/message for display; branch on stable codes, not text. |
| `summary` | string | Backend-provided summary. |
| `recommended_actions` | array of strings | Backend-provided user actions. |
| `provider_statuses` | array | Entries contain `provider`, `verdict`, `detail`, and nullable `latency_ms`. A missing/failed check is not a clean result. |
| `floors_applied` | array of strings | Risk floors applied by the scoring engine. |
| `caps_applied` | array of strings | Score caps applied by the scoring engine. |
| `low_risk_assurance` | string or null | `none`, `limited`, or `reasonable`; only applies to LOW. Never present a result as guaranteed safe. |

Known provider verdicts include `listed`, `suspicious`, `clean`, `not_listed`, `unknown`, `error`, `timeout`, `rate_limited`, `unavailable`, `not_configured`, and `skipped_privacy`. Unknown values must be presented conservatively (for example, “could not be checked”), never as safe.

## Status response

`GET /v1/status` returns:

```json
{
  "api_version": "1",
  "contract_version": "1.0",
  "providers_configured": {
    "web_risk": false,
    "urlhaus": false,
    "virustotal": false,
    "urlscan": false
  },
  "url_ml_enabled": false,
  "url_ml": {"enabled": false, "state": "disabled"},
  "max_message_chars": 5000,
  "max_urls_per_message": 5,
  "max_request_bytes": 65536,
  "rate_limit_per_minute": 30
}
```

Provider values are booleans only; no credentials are returned. URL ML is not wired to a model and must remain disabled.

## Version headers

Every response, including errors, carries:

- `X-AgisNet-Api-Version: 1`
- `X-AgisNet-Contract-Version: 1.0`
- `X-Request-ID: <server-generated id>`

The URL major version is `/v1`. Within v1, changes are additive. Stop interpreting a response if its API major version is not `1`; ignore unknown response fields and handle unknown enum values conservatively. A missing version header is a failed check, not a result.

## Error contract

Errors use this envelope and never echo submitted content:

```json
{
  "error": {
    "code": "unauthorized",
    "message": "Authentication is required.",
    "request_id": "server-generated-id"
  }
}
```

`fields` may be present for validation errors and contains only allowed field names. Branch on `error.code`, not `message`.

| HTTP | Code(s) | Client behavior |
|---|---|---|
| 400 / 422 | `invalid_request`, `empty_message` | Correct the request; do not retry unchanged. |
| 413 | `message_too_long`, `payload_too_large` | Tell the user what limit was exceeded; do not truncate silently. |
| 415 | `unsupported_media_type` | Send JSON. |
| 401 | `unauthorized` | Stop; obtain a valid token through an approved provisioning process. Do not loop. |
| 429 | `rate_limited` | Wait for `Retry-After`, then retry within the bounded policy. |
| 503 | `busy`, `auth_not_configured` | For `busy`, honor `Retry-After`; for not-configured, use backoff and report unavailable if it persists. |
| 404 / 405 | `not_found`, `method_not_allowed` | Fix the route or method; do not retry unchanged. |
| 500 / other | `internal_error`, `http_error` | Treat as no verdict. At most one bounded retry for the documented retryable errors. |

All failures mean “no verdict”; none may be mapped to LOW or safe.

## Limits, deadlines, and retry guidance

Defaults reported by the backend are 5,000 message characters, 65,536 request bytes, 5 URLs per message, 30 requests per minute per install (burst 10), and 8 concurrent analyses. Read live limits from `/v1/status`.

The backend contract recommends a 5-second connect timeout, 15-second read timeout, and at most 2 retries for rate limiting, busy/not-ready server responses, internal errors, network failures, or timeouts. Use exponential backoff with jitter (1-second base, 30-second cap) and honor `Retry-After`. Analysis is stateless/idempotent according to the contract; never retry other 4xx responses unchanged.

## Authentication blocker

Backend bearer tokens are HMAC-signed as `agt1.<install_id>.<expiry>.<signature>`. The signing key comes from the backend-only `AGISNET_APP_TOKEN_SECRET`; it must never be embedded in the APK. The current backend exposes no Android installation-enrollment, token exchange, or refresh endpoint. Its `python -m agisnet.tools.issue_token` utility mints tokens for an operator from the backend secret and prints the resulting credential.

Therefore:

1. Do not put the backend master secret in Android code, resources, `BuildConfig`, or the APK.
2. Do not invent a token-signing or authentication bypass in the app.
3. Keep the Android authentication interface explicit. The app accepts an operator-issued install token but does not issue, sign, refresh, or bypass tokens; tests use synthetic tokens with an offline mock transport.
4. Do not claim authenticated Android-to-backend integration until an approved secure provisioning/enrollment mechanism exists.
5. Any future enrollment design requires owner approval and a backend change; it is outside this Android-only milestone.

The Android client stores the entered install token as AES-GCM ciphertext in private app preferences and keeps its non-exportable AES key in Android Keystore. The token is sent only in the bearer authorization header. The app does not store analyzed message text.

## Android app behavior

- The debug build defaults to `http://10.0.2.2:8000` for an Android Emulator reaching a backend bound to host loopback. Debug cleartext is allowed only for that emulator host.
- Set Gradle property `agisnetBackendUrl` to supply a build-time default URL. The Android app also continues to allow an operator to change its base URL in Settings.
- Release builds require HTTPS. Render terminates public TLS and forwards requests to the FastAPI service; the Android app connects to the HTTPS `onrender.com` base URL.
- The app checks internet connectivity before enabling analysis, requires a configured URL and operator-issued token, validates response version headers, and displays only backend-supplied result fields.
- Unit/API integration tests use a Ktor mock engine and synthetic responses; they do not call the live backend and do not represent successful live integration.

## Network and privacy constraints

The backend launcher defaults to `127.0.0.1:8000` and does not terminate TLS. Android Emulator commonly addresses the host loopback through `10.0.2.2`, but this exact setup must be connectivity-tested without changing the backend to bind publicly. Do not expose the development service to the public internet. Production requires HTTPS.

Only user-initiated, user-confirmed text may be sent. Do not collect SMS automatically, upload contacts, or log/store raw messages, URLs, senders, or tokens. The backend processes content in memory, masks sensitive URL components before eligible provider checks, does not visit or expand URLs, and may skip external checks for privacy. A `low` result is not a guarantee of safety.
