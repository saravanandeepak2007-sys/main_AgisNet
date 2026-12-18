# AgisNet API contract, version 1

This is the contract between the AgisNet Android app and the backend. It is generated from, and tested against, the code:

| File | What it is |
|---|---|
| `contracts/openapi.v1.json` | The OpenAPI 3 document: endpoints, request and response schemas, error codes, enumerations, versions |
| `contracts/examples/*.json` | Golden request/response pairs made by running the real analysis with a fake transport |
| `python -m agisnet.tools.export_contract --check` | Exits 1 if either differs from the code (a contract change must be deliberate) |

**Read this first.** A risk score is **not a probability**. A **Low** result is **never a guarantee of safety**. A check that failed, timed out or did not run is reported as such and is **never** treated as clean. Messages and links are processed in memory and are never stored or logged by the backend.

## Versioning

- The major version is in the URL: `/v1/...`. Every response, errors included, carries `X-AgisNet-Api-Version: 1` and `X-AgisNet-Contract-Version: 1.0`.
- **Within v1 the server may only add**: optional response fields, new enum values, new endpoints, new error codes. The client must **ignore unknown fields**, **tolerate unknown enum values** and **tolerate unknown error codes**.
- **Breaking** (needs `/v2`, served alongside v1 for a stated period): removing or renaming a field, changing a type or a meaning, making a request stricter, removing an enum value.
- `contract_version` in the analysis response is `MAJOR.MINOR`. A client should refuse to interpret a response whose major is not the one it was built for, and show a neutral "update the app" message, never a verdict.
- Requests are **strict**: an unknown request field returns 422. Send only the fields below.
- **Unknown values are never safe.** Show an unknown `risk_level` as the most cautious level you know; show an unknown provider `verdict` as "could not be checked".

## Authentication

Every `/v1` endpoint needs `Authorization: Bearer <token>`. Tokens look like `agt1.<install_id>.<expiry>.<signature>`; the operator issues them with `python -m agisnet.tools.issue_token`. A token expires (at most 400 days) and can be revoked per install.

Every token failure, whether missing, malformed, wrong signature, expired or revoked, returns the **same** `401 unauthorized` with `WWW-Authenticate: Bearer`. The reason is only in server logs. Do not retry a 401 in a loop: obtain a new token.

## Endpoints

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/` | no | Public service landing response |
| GET | `/health` | no | Liveness. Constant `{"status":"ok"}`. Never calls a provider |
| GET | `/ready` | no | `{"status":"ready"}`, or 503 `not_ready` until authentication is configured |
| GET | `/v1/status` | yes | Versions, limits, which external checks are configured |
| POST | `/v1/analyze` | yes | Analyse one message |

### `POST /v1/analyze`

Request (`Content-Type: application/json`):

| Field | Type | Notes |
|---|---|---|
| `text` | string, required | 1 to 20,000 characters by schema. The **effective limit is `max_message_chars`** from `/v1/status` (5,000 by default); longer text returns `message_too_long`. Text with nothing readable (blank, zero-width only) returns `empty_message` |
| `kind` | `"sms"` \| `"email"` \| `"text"`, default `"sms"` | Where the text came from |
| `sender` | string or null, up to 64 characters | Optional sender id or number. Used in memory only |

Response `200`: the **AnalysisResult**:

| Field | Type | Meaning |
|---|---|---|
| `contract_version` | string | `"1.0"` |
| `risk_score` | integer 0 to 100 | Low 0 to 29, Medium 30 to 64, High 65 to 100. **Not a probability** |
| `risk_level` | `low` \| `medium` \| `high` | Derived from the score |
| `confidence` | number 0 to 1 | How much to trust the verdict. **Independent of the score**: a Low score with low confidence means "we could not check much" |
| `confidence_level` | `low` \| `medium` \| `high` | Derived from `confidence` |
| `coverage` | object | `value` 0 to 1, plus `answered`, `failed` (source to reason), `missing`, `not_applicable`, `by_group`: which checks actually ran |
| `primary_category` | category or null | The main kind of risk found |
| `category_scores` | object | Category to 0..100 |
| `reasons` | array of `{code, severity, title, message, category?, source?}` | Plain-language explanations, most important first. `code` is stable; `title`/`message` are for display |
| `summary` | string | One or two sentences for the user |
| `recommended_actions` | array of strings | What the user could do |
| `provider_statuses` | array of `{provider, verdict, detail, latency_ms}` | One entry per check, in a **fixed order** (source order). See the verdict table |
| `floors_applied`, `caps_applied` | arrays of strings | Which safety floors or caps shaped the score (for support and debugging) |
| `low_risk_assurance` | `none` \| `limited` \| `reasonable` \| null | How much a Low result may be trusted. Never "safe" |

Categories: `phishing`, `malicious_url`, `otp_scam`, `financial_fraud`, `impersonation`, `spam`.

**Provider verdicts** (`provider_statuses[].verdict`):

| Verdict | Meaning | May be shown as |
|---|---|---|
| `listed`, `suspicious` | The source flagged it | a warning |
| `clean` | Analysed, nothing found. Not a guarantee | "nothing found" |
| `not_listed` | Absent from that source's list. **Not proof of safety** | "not on this list" |
| `unknown`, `error`, `timeout`, `rate_limited`, `unavailable` | No answer | "could not be checked" |
| `not_configured` | The server has no credentials for it | "not checked" |
| `skipped_privacy` | Deliberately not asked, to protect the user (the link looked private or sensitive) | "not checked, to protect your privacy" |

Only the first rows are answers. **Every "no answer" verdict is a failed check, never a clean one.** With a link and no answering source, the backend returns at least **Medium** with the reason `URL_UNVERIFIED`.

Examples: `contracts/examples/analyze_*.json`.

### `GET /v1/status`

```json
{"api_version": "1", "contract_version": "1.0",
 "providers_configured": {"web_risk": true, "urlhaus": true, "virustotal": true, "urlscan": true},
 "url_ml_enabled": false, "url_ml": {"enabled": false, "state": "disabled"},
 "max_message_chars": 5000, "max_urls_per_message": 5, "max_request_bytes": 65536, "rate_limit_per_minute": 30}
```

`providers_configured` says whether the server holds a key. It never contains a key. `url_ml.enabled` is always `false` in this build; `url_ml_enabled` is a deprecated alias kept for compatibility.

## Errors

Every error has this shape (and nothing the caller sent is ever echoed back):

```json
{"error": {"code": "rate_limited", "message": "Too many requests. Please wait and try again.", "request_id": "3f2a...", "fields": ["text"]}}
```

`message` is static text; branch on `code`, never on `message`. `request_id` is also in the `x-request-id` header: quote it when reporting a problem. `fields` appears only for validation errors and names only `text`, `kind`, `sender` or `body`.

| `code` | HTTP | Retry? | What the client does |
|---|---|---|---|
| `invalid_request` | 422, 400 | no | Fix the body (see `fields`) |
| `empty_message` | 422 | no | Nothing readable; ask for the message |
| `message_too_long` | 413 | no | Shorten to `max_message_chars`; tell the user, do not truncate silently |
| `payload_too_large` | 413 | no | Whole request exceeds `max_request_bytes` |
| `unsupported_media_type` | 415 | no | Send `application/json` |
| `unauthorized` | 401 | no | Get a new token |
| `rate_limited` | 429 | **yes**, after `Retry-After` | Wait, then retry. Repeated bad tokens also return this |
| `busy` | 503 | **yes**, after `Retry-After` | Server at capacity |
| `auth_not_configured` | 503 | yes, with backoff | Server not ready; not the user's fault |
| `not_found` | 404 | no | Wrong path |
| `method_not_allowed` | 405 | no | Wrong method (see `Allow`) |
| `internal_error` | 500 | once, after a short backoff | Then show a neutral message |
| `http_error` | other | no | Treat as a failed check, never as safe |

An error means **no verdict**. The app must never show "safe" because a request failed.

## Limits (defaults; the live values are in `/v1/status`)

Request body 64 KB. Message 5,000 characters. At most 5 links are checked per message; more adds the reason `LINKS_NOT_CHECKED` and at least Medium. Rate limit 30 requests per minute per install, burst 10. Server capacity 8 concurrent analyses.

## What the backend does with links (for privacy copy in the app)

Links are extracted, normalised and cleaned on the server. Tokens, one-time codes, e-mail addresses and phone numbers inside a link are **masked before any external check**. A link that points to a private or local address, uses an unsupported scheme, is invalid or is too long is **never sent to any external service** (its checks are reported as `skipped_privacy`). A link that was masked is never submitted to a service that would fetch or publish it. Shortened links are **not opened or expanded**. The backend never visits a link.
