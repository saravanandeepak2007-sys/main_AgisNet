# AgisNet Backend (Step 1 - foundation)

Python backend for the AgisNet Hybrid Fraud Detection Risk Engine.
**Step 1 delivers only:** project skeleton, typed configuration, environment-based secret
handling and secure (redacting) logging. No external API calls and no risk engine yet.

The existing URL ML project is **never modified** by this backend. It is only referenced by path
(`AGISNET_ML_PROJECT_ROOT`) and will be opened read-only from Step 4.

## Place it next to your ML project

```
<your workspace>/
  URL_Phishing_Detection_Combined/     <- existing ML project (untouched)
  agisnet_backend/                     <- this folder
```

## Setup (Windows PowerShell)

```powershell
cd agisnet_backend
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
copy .env.example .env        # then edit .env (never commit it)
```

Linux / macOS: `python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements-dev.txt && cp .env.example .env`

## Run / verify

```powershell
python -m pytest                         # 93 tests
python -m agisnet.tools.check_config     # validates .env, prints a SAFE summary (no secrets)
python -m agisnet.tools.redaction_demo   # shows redaction with fake secrets
```

## Security rules (apply to every later step)

1. Secrets exist only in `.env` (git-ignored) or real environment variables. All are `SecretStr`.
2. A blank key = provider not configured -> later reported as `UNKNOWN`, **never "safe"**.
3. Never log message bodies, OTPs or URLs with query strings. Log `fingerprint(...)` + reason codes.
4. All log output (including third-party libraries, tracebacks and `extra=` fields) is redacted.
5. Validation errors never echo the offending value.
6. `AGISNET_ENV=prod` requires `AGISNET_APP_TOKEN_SECRET` (>= 32 chars) and forbids DEBUG logging.
7. When the HTTP layer arrives (Step 7) run uvicorn with `log_config=None` so its access log
   goes through the redacting root handler.

## Layout

```
agisnet/core/        settings.py  redaction.py  logging_setup.py  fingerprint.py
agisnet/api/         (Step 7)      agisnet/providers/   (Step 5)
agisnet/analyzers/   (Steps 3,4,6) agisnet/resilience/  (Step 5)
agisnet/scoring/     (Step 2)      agisnet/explain/     (Step 2)
agisnet/tools/       check_config.py  redaction_demo.py
tests/               settings, redaction, logging, fingerprint, repo-hygiene
```

## Step 2 — Risk scoring engine (offline, fake signals only)
- `agisnet/contracts.py`: `Signal`, `ProviderStatus`, `AnalysisResult`, enums.
- `agisnet/scoring/`: `ScoringConfig` (all weights, floors, caps), `RiskEngine`.
- `agisnet/explain/`: reason-code catalogue and plain-English explanations.
- `agisnet/tools/fake_signals.py`, `agisnet/tools/scoring_demo.py`: fake data only. Demo: `python -m agisnet.tools.scoring_demo`
- No live API calls, no model loading, no endpoints.

## Step 3 — URL extraction, normalisation, privacy-safe sanitisation (offline)
- `agisnet/analyzers/urls/`: `extract_urls(text, kind)`, `process_url(raw)`, `UrlConfig`, `skipped_provider_statuses()`.
- Only `UrlResult` (masked, fragment/userinfo-free, keyed `url_id`) may be logged, stored or sent out. The original URL lives
  only inside `ProcessedUrl` in memory and is hidden from repr/str/JSON.
- Share status: ALLOWED / REDACTED_ONLY (lookups with the masked URL only) / SKIPPED (never leaves the server).
- Short links are flagged, never visited or expanded. No network, no API calls, no models, no endpoints.
- Demo: `python -m agisnet.tools.url_demo`

## Step 4 — Optional URL ML provider (structure only; model execution is DISABLED)
**Status: no model is loaded, opened or executed anywhere. Model authenticity is NOT verified and ML inference is NOT operational.**

- `agisnet/providers/url_ml.py`: `UrlMlProvider.assess(url)` returns a `ProviderStatus` (+ a `Signal` only after a real
  prediction) for the existing `URL_ML` source. The Step 2 engine applies its unchanged 25-point cap.
- Config (`.env`): `AGISNET_URL_ML_ENABLED=false` (default) and `AGISNET_URL_ML_MODEL_DIR=` (blank; absolute, or relative to
  `AGISNET_ML_PROJECT_ROOT`; resolved lazily, confined to the project root, never read). Nothing happens at start-up.
- Safe states (never "clean", never a fabricated prediction): disabled / no dir / invalid dir -> `NOT_CONFIGURED`;
  not verified or load failed -> `UNAVAILABLE`; Step 3 `SKIPPED` -> `SKIPPED_PRIVACY`; runner exception or invalid output -> `ERROR`.
  A low model score is `NOT_LISTED` (weak, never proof of safety) and adds no risk.
- Privacy: only the Step 3 *sanitised* URL can reach a runner; no network, no raw URLs in logs.
- Config alone can never switch inference on. A model runs only if the application wires in BOTH a `UrlModelVerifier`
  (provenance/hash check) and a `runner_factory` (the loader) — neither exists yet.
- ML dependencies stay out of `requirements.txt`; `requirements-ml.txt` is intentionally empty until versions are verified.

**Deferred to the final Enhancement phase:** provenance verification (SHA-256 allowlist), model loading and class-order check,
pinned ML dependencies matching the training environment, real inference tests, the original feature extractor and the
trailing-slash / sanitisation parity investigation, calibration (threshold 0.5 and the linear strength mapping are placeholders),
performance and security audit.

## Step 5 — Threat-intelligence clients and resilience (built and tested with a FAKE transport; NO live call has ever been made)

Clients for Google Web Risk, VirusTotal, URLhaus and urlscan.io in `agisnet/providers/`, plus `agisnet/resilience/` (bounded retry with
backoff, circuit breaker, local quota). Keys come only from your local `.env` (`AGISNET_WEB_RISK_API_KEY`, `AGISNET_VIRUSTOTAL_API_KEY`,
`AGISNET_URLHAUS_AUTH_KEY`, `AGISNET_URLSCAN_API_KEY`); they are never logged, returned or put in a repr.

**Rules enforced once in `providers/base.py`:** a SKIPPED URL never reaches a provider; only the masked `scan_url` is ever sent;
submit-type providers (urlscan) need `submit_allowed` (so never short links or redacted URLs); a missing key, open breaker, exhausted quota,
timeout, HTTP error or unrecognised response is a FAILURE status, never CLEAN. "No match" is NOT_LISTED, not CLEAN. Only
`providers/transport.py` may import the network stack (HTTPS only, host allowlist, no redirects, response-size cap).

**urlscan submissions are OFF by default** (`UrlscanConfig.submit_enabled=False`): a submission makes a third party fetch the page.
**VirusTotal** is looked up by SHA-256 of the URL (only a hash leaves) and never submitted.

**Unverified against the live services (confirm with an approved live test before relying on them):** URLhaus response values
(`ok` is inferred; `no_results` is documented by a secondary source), VirusTotal's 404 body, urlscan's "404 until finished" behaviour.
Thresholds (VirusTotal engine counts, urlscan score 50) are uncalibrated and configurable.

**Terms:** VirusTotal's public API is for non-commercial use with low limits (about 4/min, 500/day); Web Risk is billed; URLhaus is free
under fair use and commercial use may need a licence; urlscan has plan-based quotas and public/unlisted scans may be visible to others.
Check each provider's current terms before launch.

## Step 6 — Message-rule analyzer (local only; no network, no ML, never logs or stores message text)

`agisnet/analyzers/messages/` turns a message (plus the safe Step 3 `UrlResult`s and an optional sender) into `MESSAGE_RULES` signals
and one `ProviderStatus` for the Step 2 engine: `MessageRuleAnalyzer().analyze(text, urls=..., sender=...).engine_inputs()`.
It is NOT wired into any pipeline or endpoint yet (Step 7).

**Rules** (codes reuse the Step 2 catalogue; only `IP_ADDRESS_LINK` and `LOOKALIKE_LINK` are new): OTP sharing requests, credential
requests (password/CVV/ATM PIN), KYC and account-block threats, UPI collect/PIN/QR "receive money" scams, fee/payment requests, prize
claims, delivery-fee scams, government/authority impersonation, bank/brand impersonation (checked against a small, hand-written, PARTIAL
list of official domains), numeric-sender mismatch, urgency, promotional spam, and the Step 3 link flags (shortener, raw IP, look-alike host).

**How false positives are limited:** every rule needs several facets in proximity (for example OTP + a request verb aimed at the user),
never one keyword. "Never share your OTP", "we will send you an OTP" and "if anyone asks you to share it" are not requests. Urgency alone is
capped at 0.3 and can never reach Medium; threat + account words with no way to act produce nothing; a collect request or UPI PIN prompt
with no bait is ignored; a link on the claimed bank's own domain lowers KYC wording to a weak signal. Strengths feed the existing engine
unchanged, so the Step 2 floors (40 for OTP/KYC/UPI at strength 0.5 and above), caps and discounts still decide the score.

**Honest status:** empty text is UNKNOWN, non-text input is ERROR, and a message mostly in a script the rules do not cover (Devanagari,
Arabic, Cyrillic, CJK) or mostly Tamil script with no match is UNKNOWN (`unsupported_language` / `partial_language_coverage`), never
"no rule matched". Long input is truncated at `RuleConfig.max_chars` and says so.

**Languages:** English, a starter set of Tamil-English (Thanglish) phrases, and a few Tamil-script phrases. The lists are a starter set,
not exhaustive, and there is no claim of full multilingual coverage; Hindi and other languages are not covered.

**Privacy:** the text is processed in memory only. Results hold reason codes, numbers and a static facet vocabulary; nothing is persisted;
the single log line records only a match count. The optional sender is used for one numeric-vs-brand comparison and is never stored.

**Uncalibrated:** all strengths, windows and word lists are reasoned defaults, not fitted to real data (Step 8). They are configurable
through `RuleConfig`. The ML cap and the unverified-link floor in `ScoringConfig` are unchanged and also uncalibrated.

## Step 7 — Orchestrator and FastAPI endpoints (no live third-party call has ever been made; tests use a fake transport)

**Install:** `pip install -r requirements.txt` (adds pinned `fastapi`, `starlette`, `uvicorn`; `requirements-dev.txt` adds `httpx` for the test client only).
Importing `agisnet` and Steps 1–6 does not import the web framework; only `agisnet.api` does.

**Run (local):** `python -m agisnet.api.server`. It binds to 127.0.0.1, has the access log off and does **not** terminate TLS.
Put a TLS reverse proxy in front of it if a phone must reach it. Rate limits are kept per process, so run one worker or add a shared store later.

**Issue an app token** (the secret stays in your local `.env`, never in chat): set `AGISNET_APP_TOKEN_SECRET` (32+ characters), then
`python -m agisnet.tools.issue_token --days 90`. The token is printed once; the secret is never printed. To revoke one install, add its id to
`AGISNET_REVOKED_INSTALL_IDS`; to revoke all, rotate the secret.

| Endpoint | Auth | Purpose |
|---|---|---|
| `GET /health` | none | constant `{"status":"ok"}` |
| `GET /ready` | none | 200 only if auth is configured |
| `GET /v1/status` | bearer | which providers are configured; `url_ml_enabled` is always false |
| `POST /v1/analyze` | bearer | body `{"text","kind"?,"sender"?}`; the response is the unchanged `AnalysisResult` |

**Safety rules in force:** body-size cap (declared and streamed), JSON-only, unknown fields rejected, per-install rate limit, failed-auth limiter per client IP,
concurrency cap (503 `busy`), generic 401 for every token failure, static error messages that never echo input, security headers, no CORS, docs off,
`/openapi.json` only outside prod. One log line per request: method, route label, status, time, server-made request id. No text, URL, sender, token or key is
logged, stored or returned. URL ML stays disabled and no model is loaded.

**FastAPI telemetry finding:** FastAPI 0.165 has built-in OpenTelemetry that can record request bodies and exception text. It is switched off explicitly
(`NO_TELEMETRY`) and a test pins it, even when `FASTAPI_OTEL_AUTO_CONFIGURE=true`. `httpx2` is not pinned (very new, unvetted); Starlette's deprecation notice is filtered in pytest config.

**Uncalibrated defaults:** `unchecked_links_strength` 0.45, the 5-URL limit, the rate limits and the 8-second deadline are reasoned defaults, not fitted to data.
The ML cap and the unverified-link floor remain configurable and uncalibrated. More than 5 links adds a `LINKS_NOT_CHECKED` signal (never CLEAN).

## Step 8 — Failure testing and the calibration framework (NOT calibrated: no labelled data has been run)

**No scoring weight, threshold or floor was changed.** A test pins the defaults (Medium 30, High 65, ML cap 25, unverified-link floor 30,
high-requires-non-ML 40, the five minimum-risk floors, discounts and confidence caps). The ML cap and the unverified-link floor remain
configurable and uncalibrated. **No accuracy, precision, recall or F1 figure exists for AgisNet.**

**Failure harness** (`tests/harness_faults.py` plus five `test_step8_*` files; fake transport and a fake clock only, no real key, no network):
- 27 faults x 4 providers: timeout, connection error, 429 (several `Retry-After` forms), 5xx, 401/403/400, redirect, empty/HTML/truncated/array/null/string bodies, wrong types, nested JSON, bad UTF-8, absurd numbers. Property: a failed check is never read as clean, carries no threat signal, makes at most one retry and leaks no key, URL or host.
- Circuit breaker (open, single trial, reset, per-provider isolation), quota and cooldown, deadlines, missing or blank keys, concurrency.
- Exhaustive scoring matrix (625 provider answer/outage combinations): a listing is never masked by an outage; no answer on a link is never Low and never "assured"; replacing an answer by a failure never lowers risk; ML alone never reaches High.
- End to end through the real API with faults: always a cautious 200, never a 5xx, nothing leaked.
- A hand-written synthetic false-positive / false-negative corpus (`tests/fixtures/fpfn_cases.py`) pins TODAY's known mistakes. It is **not a benchmark** and no rate may be derived from it.

**Bugs the harness found and fixed (Step 5 provider code, minimal changes):**
1. Web Risk read any 200 body other than `{}` (for example `{"error":...}`) as NOT_LISTED. It is now an ERROR.
2. After an outage, a half-open breaker trial refused locally (spent deadline or quota cooldown) was never released, so the provider stayed `circuit_open` until restart. Added `CircuitBreaker.abandon_trial()`.
3. `Retry-After: nan` or a negative value disabled the cooldown after a 429. Unusable values now fall back to 60 seconds (huge values stay capped at 300).
4. On Python 3.11, deeply nested JSON raised `RecursionError` out of the urlscan submit path. It is now a bad response.

**Test isolation fix:** a developer's real `.env` (absolute path) changed the outcome of four Step 7 tests. `tests/conftest.py` now ignores the real `.env` for every test. Verified with a real-looking `.env` present.

**Calibration framework** (`agisnet/evaluation/`, `python -m agisnet.tools.calibrate`, format in `calibration/README.md`): offline, report-only, reads one local JSONL file.
Metrics are withheld below 200 examples per class (`--allow-small` stamps the report as a pipeline check only); undefined rates are `None`, not 0; every proportion has a
Wilson 95% interval; sweeps never use the `test` split, never write a config and never name a best value; reports hold ids and numbers, never message text.
`calibration/example_SYNTHETIC.jsonl` has eight invented lines for the plumbing only.

**Not done, by design:** the real calibration run (needs a labelled dataset with genuine legitimate messages), any model change, live provider calls, Step 9.

## Step 9 — Android API contract and the future URL-ML architecture (ML is still DISABLED and unwired)

**Contract (stable, version 1.0).** `agisnet/api/contract.py` is the single source of truth: versions, error catalogue (13 codes), enums, client guidance and the OpenAPI builder.
- Versioning: the major version is in the URL (`/v1`). Every response, including errors and 500s, carries `X-AgisNet-Api-Version: 1` and `X-AgisNet-Contract-Version: 1.0`. Changes inside v1 are additive only. Clients must ignore unknown fields and treat unknown enum values or error codes as "unknown", never as safe. Requests stay strict (unknown field gives 422).
- `GET /v1/status` gained `api_version`, `contract_version` and `url_ml {enabled, state}`. `url_ml_enabled` stays as a deprecated alias and is always false.
- `provider_statuses` and signals now come in a fixed order (by source), so responses are reproducible. Only the order changed, never a value.
- Committed snapshots: `contracts/openapi.v1.json` and 18 golden examples in `contracts/examples/` (real responses made with fake keys and a fake transport). Check them with `python -m agisnet.tools.export_contract --check`; regenerate with `python -m agisnet.tools.export_contract`. A FastAPI upgrade will change the snapshot and fail the drift test on purpose.
- Docs: `docs/API_CONTRACT.md`, `docs/ANDROID_INTEGRATION.md`, `docs/URL_ML_INTEGRATION_PLAN.md`.

**Future URL ML (structure only).** `agisnet/providers/url_ml_manifest.py` holds a strict `ModelManifest`, a `ManifestVerifier` and a closed `ActivationEvidence` gate (nine items, all False in `CURRENT_EVIDENCE`).
- The verifier only hashes bytes. It never imports joblib, pickle or sklearn and never deserialises anything. A test proves a hostile pickle with a matching hash is accepted by the verifier and never executed.
- The trust anchor `expected_manifest_sha256` must come from the operator, outside the model folder. Symlinks, path tricks, oversized files and unapproved manifests all fail with static reasons.
- Nothing in `api`, `orchestrator`, `scoring` or `analyzers` imports this module. `contracts/url_ml_manifest.TEMPLATE.json` is placeholders and must fail validation.

**Found and fixed in Step 9.** (1) A 500 error response had no security, request-id or version headers. (2) Provider statuses arrived in thread-finish order. (3) `AnalyzeRequest` was missing from the OpenAPI document.

**Limitations.** Nothing is calibrated and scoring defaults are unchanged. Not decided: token enrolment flow, certificate pinning, the Play-policy route for automatic SMS, hosting and the privacy notice. No Android code yet (Step 10). The model files, extractor and training versions are still missing, so no real inference has run. No live provider call has ever been made.

**Final Step 9 verification findings.**
- *"No ML library loaded" checks were environment-sensitive.* Three older tests asked "is numpy in `sys.modules`?". That is also true when the Python install itself pre-loads numpy (a `.pth` file, `sitecustomize`, a conda base install or a pytest plugin), even though AgisNet never imported it, so they failed there for no reason connected to the backend. They now use `tests/ml_isolation.py`: pre-loaded ML modules are removed, a tripwire records every import attempt, and a test fails if any code under `agisnet/` tries to import an ML library, including inside `try/except ImportError`. Four self-tests prove the helper still catches a real violation in a polluted environment.
- *Telemetry test:* `test_telemetry_is_disabled_even_if_the_environment_asks_for_it` could not be reproduced (OTEL SDK installed, OTEL env vars, the auto-instrumentation agent, FastAPI 0.158 to 0.168). It is unchanged.
- *Android guide gap:* it did not mention the per-response version headers. It does now, and a test pins it.

## Render deployment

The repository root `render.yaml` defines deployment of the existing FastAPI service.
See [docs/RENDER_DEPLOYMENT.md](docs/RENDER_DEPLOYMENT.md) for the Blueprint settings,
required secret, optional provider credentials, Android base-URL property, and manual
public-service verification steps. Deployment is not complete until an operator creates
the Render service, configures its token-signing secret, and verifies the actual HTTPS URL.
