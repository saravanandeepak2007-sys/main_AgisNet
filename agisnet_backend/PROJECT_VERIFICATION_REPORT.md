# AgisNet Project Verification Report

**Review date:** 2026-12-16  
**Scope:** `agisnet_backend` in the current workspace  
**Review type:** source/document inspection and attempted local test execution  
**Disposition:** implementation review completed; runtime verification is incomplete

## Executive summary

AgisNet is a Python/FastAPI backend prototype with a privacy-oriented URL/message analysis pipeline, external threat-intelligence adapters, deterministic scoring, token authentication, and a versioned Android-facing API contract. The source and documentation describe substantial offline tests and defensive handling. URL ML inference is intentionally disabled; live provider behavior, real-data calibration, Android code, and production deployment are not complete.

No source or configuration code was changed during this review. A project backup could not be created: the available shell failed before executing any command because the Windows sandbox backend is unavailable. The requested report is the only new project file. Consequently, the original source remains untouched, but the explicit backup requirement is **not verified or satisfied**.

The full pytest suite was **not run**. The VS Code test runner reported that no tests were available through its test extensions, and a Python invocation previously attempted in this workspace reported `No module named pytest`. These results are not a passing test result. In particular, the telemetry test's runtime outcome and any current failing/skipped counts remain unknown.

## 1. Repository and dependency audit

### Observed structure

The project is organized into:

- `agisnet/core/`: settings, fingerprinting, redaction, logging
- `agisnet/analyzers/urls/` and `agisnet/analyzers/messages/`: local URL and message analysis
- `agisnet/providers/` and `agisnet/resilience/`: threat-intelligence clients, transport, retry, quota, and circuit breaker
- `agisnet/scoring/`, `agisnet/explain/`, and `agisnet/orchestrator/`: risk calculation, explanations, and pipeline composition
- `agisnet/api/`: FastAPI application, auth, middleware, errors, schemas, and API contract
- `agisnet/evaluation/` and `agisnet/tools/`: offline calibration and developer utilities
- `tests/`, `contracts/`, `docs/`, and `calibration/`

The inventory tool reported 98 Python source/test files, 20 JSON contract/example files, 3 documentation files, and a synthetic calibration sample. The workspace root exposed `agisnet_backend` as the project directory; no Android application or deployment project appeared in the inspected inventory.

### Requirements

- [`requirements.txt`](./requirements.txt) declares Pydantic, Pydantic Settings, and pinned FastAPI/Starlette/Uvicorn versions.
- [`requirements-dev.txt`](./requirements-dev.txt) adds pytest and pinned httpx for the test client.
- [`requirements-ml.txt`](./requirements-ml.txt) intentionally contains no packages pending model provenance and compatible-version verification.
- [`pyproject.toml`](./pyproject.toml) contains pytest discovery/configuration, but no dependency build/install metadata was observed there.

The runtime package inventory could not be read. Python was invoked from a Python 3.11 installation path, but its exact patch version and installed package versions were not verified.

### Documentation gaps and inconsistencies

- [`README.md`](./README.md) still gives the initial Step 1 verification command as “93 tests”; the current test tree contains substantially more test functions. That count is stale and should not be used as current evidence.
- The README preserves staged-development history, including statements such as Step 6 not being wired yet, while the current [`service.py`](./agisnet/orchestrator/service.py) wires message rules into analysis. Later sections document the subsequent integration. Readers should use the current code and later phase notes rather than earlier-stage statements in isolation.
- [`docs/URL_ML_INTEGRATION_PLAN.md`](./docs/URL_ML_INTEGRATION_PLAN.md) and the README clearly label model activation as future work; no model execution should be inferred from the presence of the provider/manifest code.
- The historical handover's claims about 843 tests and separate ML-project contents were not independently verified against this workspace.

## 2. Environment and test execution

| Check | Result | Evidence |
|---|---|---|
| Python executable available | Python 3.11 installation path was used; exact patch version not captured | Earlier `python -m pytest` attempt in this workspace |
| pytest availability | Missing from that interpreter | Output: `No module named pytest` |
| VS Code test discovery | No tests available through the registered test extension | `runTests` response; it explicitly says no tests were run |
| Full pytest pass/fail/skip totals | Not available | No successful pytest execution |
| Isolated environment setup | Not performed | The shell backend failed before executing commands; creating an environment would modify the project before a backup was available |
| Live provider checks | Not performed | Explicitly out of scope; code and README specify fake transports for tests |

The `tests/` tree contains numerous scenario and parameterized tests, but source inspection cannot establish which cases pass, fail, or skip. A test-function inventory is not equivalent to pytest collection or an executed result.

### Telemetry test investigation

The test [`test_telemetry_is_disabled_even_if_the_environment_asks_for_it`](./tests/test_step7_api.py) sets `FASTAPI_OTEL_AUTO_CONFIGURE=true`, constructs the application, and asserts both that all configured telemetry channels are disabled and that FastAPI's native telemetry reports disabled. The application factory [`app.py`](./agisnet/api/app.py) supplies an explicit `NO_TELEMETRY` configuration including `auto_configure=False`.

The test could not be executed in this environment, so there is no current failure trace to diagnose. The README records a prior report that this failure was not reproducible across several FastAPI versions, but that is historical evidence, not a result from this verification. To resolve it, run this test alone and the full suite in the project's pinned environment, capture the exact installed FastAPI/Starlette versions and failure traceback, and compare the pinned FastAPI telemetry API/behavior with the test's private `_telemetry` and `_native_telemetry` assertions. Do not remove, skip, or weaken the test to obtain a green run.

## 3. Security and privacy review

This is a static source review, not a penetration test or a runtime security certification.

### Controls observed

| Area | Observed implementation | Assessment |
|---|---|---|
| Authentication | [`auth.py`](./agisnet/api/auth.py) uses a strict token shape, HMAC-SHA256, domain-separated key derivation, expiry/maximum-TTL checks, constant-time comparison, and install revocation. The API returns generic token failures. | Strong design indicators; runtime tests not executed |
| Secret configuration | [`settings.py`](./agisnet/core/settings.py) uses `SecretStr`, rejects placeholders, hides validation input, and imposes production secret/log-level guards. | Strong design indicators |
| Request/body limits | [`middleware.py`](./agisnet/api/middleware.py) checks declared content length and counts streamed request bytes; [`app.py`](./agisnet/api/app.py) enforces message length and analysis concurrency. | Defensive limits present |
| Error handling | [`errors.py`](./agisnet/api/errors.py) uses static messages; request validation does not echo the body; unhandled errors log exception type rather than exception text. | Privacy-preserving by design |
| Logging | [`logging_setup.py`](./agisnet/core/logging_setup.py) installs redacting formatters; API middleware logs route labels rather than raw paths/query strings. | Strong design indicators; runtime canary tests not executed |
| URL privacy | [`processor.py`](./agisnet/analyzers/urls/processor.py) normalizes/redacts sensitive URL components and applies `ALLOWED`/`REDACTED_ONLY`/`SKIPPED` policy. | Privacy gates are present |
| Provider network boundary | [`transport.py`](./agisnet/providers/transport.py) is the intended network boundary and enforces HTTPS, host allowlisting, no redirects, response-size caps, and no URL/header content in request representations. | Restrictive design observed |
| Provider failure semantics | [`base.py`](./agisnet/providers/base.py) maps missing credentials, privacy rejection, transport errors, and malformed responses to failure statuses rather than clean results. | Fail-closed handling observed |
| API headers/exposure | [`middleware.py`](./agisnet/api/middleware.py) adds no-store, nosniff, referrer, CSP, cross-origin-resource, version, and request-ID headers. [`server.py`](./agisnet/api/server.py) disables access logs and server headers and defaults to loopback. | Appropriate controls present; actual response tests not run |
| Rate limits | [`ratelimit.py`](./agisnet/api/ratelimit.py) uses a thread-safe bounded in-memory token bucket; API applies per-install and failed-auth limits. | Effective only per process |
| ML deserialization | [`url_ml_manifest.py`](./agisnet/providers/url_ml_manifest.py) is described and tested as a hash/manifest verifier, not a model loader; the active path does not wire model execution. | ML stays disabled; no model load was attempted |

### Findings and residual risks

1. **No confirmed exploitable vulnerability was established by this static review.** This does not substitute for dynamic testing, a threat model, or a professional security assessment.
2. **TLS is not provided by the application server.** [`server.py`](./agisnet/api/server.py) documents that TLS must terminate at a reverse proxy. Production exposure without correctly configured TLS would expose bearer tokens and message contents in transit.
3. **Rate limiting and provider quotas are process-local.** Multiple workers or replicas do not share counters/breaker/quota state. The documentation correctly recommends one worker or a shared store; production scaling requires the latter.
4. **Failed-auth client identity behind a reverse proxy needs deployment-specific treatment.** The server explicitly sets `proxy_headers=False`. This avoids trusting spoofable forwarded headers, but requests arriving through one proxy can share the proxy's peer address for the IP-keyed failed-auth limiter. Preserve trusted-proxy boundaries if this is changed.
5. **Several security assertions in tests are vacuous.** For example, [`test_step7_security.py`](./tests/test_step7_security.py) contains `assert ... or True` for validation-error input leakage and a source assertion. Those cases do not prove the stated property and should be corrected in a separate test-quality change; do not treat them as effective evidence.
6. **Provider service semantics remain unverified live.** The README calls out uncertain response cases for Web Risk, URLhaus, VirusTotal, and urlscan. No live calls were made, as required.
7. **No automated check could be run here** to independently confirm the source-level privacy/security controls.

## 4. Integration verification

| Component | Source evidence | Verified conclusion |
|---|---|---|
| API endpoints | [`app.py`](./agisnet/api/app.py), [`contract.py`](./agisnet/api/contract.py) | Code defines `/health`, `/ready`, `/v1/status`, and `/v1/analyze`; API and contract versioning and error catalogue are implemented. Runtime response checks were not run. |
| Request/response contract | [`schemas.py`](./agisnet/api/schemas.py), [`contracts.py`](./agisnet/contracts.py), [`API_CONTRACT.md`](./docs/API_CONTRACT.md) | Strict request fields and typed `AnalysisResult` are defined; committed OpenAPI/examples are intended to be checked by the contract test/tool. Contract drift check was not executed. |
| URL extraction | [`processor.py`](./agisnet/analyzers/urls/processor.py) | URL extraction, normalization, sensitive-value redaction, deduplication, max-link truncation, and provider-sharing decisions are present. |
| Message analysis | [`analyzer.py`](./agisnet/analyzers/messages/analyzer.py) | Local contextual rules produce typed signals; language coverage is explicitly partial and should not be interpreted as broad multilingual detection. |
| Threat-intelligence | [`clients.py`](./agisnet/providers/clients.py), [`base.py`](./agisnet/providers/base.py), [`runner.py`](./agisnet/providers/runner.py) | Four provider clients, shared failure/privacy gates, concurrent checks, and outcome merging are present. Fake-transport tests are described but were not run. |
| Scoring | [`engine.py`](./agisnet/scoring/engine.py), [`config.py`](./agisnet/scoring/config.py) | Score, confidence, coverage, correlation discounts, floors, ML caps, and assurance are separate/configurable. Defaults are explicitly uncalibrated. |
| Orchestration | [`service.py`](./agisnet/orchestrator/service.py) | URL checks and message rules feed the scoring engine; output ordering is stabilized; URL ML is instantiated without verifier/runner activation. |
| Android | [`ANDROID_INTEGRATION.md`](./docs/ANDROID_INTEGRATION.md) | Integration requirements and client guidance exist, but Android application code, token enrolment, and device-side security are absent. |

## 5. Incomplete functionality and blockers

### Product/functionality gaps

- No Android app or client implementation.
- No production token-enrolment lifecycle; operators currently issue tokens manually.
- URL ML is not loaded, verified, or run; the external model project/artifacts were not inspected as part of this workspace review.
- Message language support is limited; Hindi and many other languages are not covered.
- No genuine labelled dataset, measured precision/recall/F1, or calibrated thresholds. The synthetic corpus is explicitly not a benchmark.
- No persistent/shared rate limiting, quota, or circuit-breaker state.
- No live provider contract verification, and urlscan submissions are disabled by default.

### Deployment blockers

- TLS termination, certificate lifecycle, and a production hosting topology are not configured here.
- No production monitoring/alerting or load-test evidence was observed.
- No distributed rate-limiter/shared quota design is implemented.
- Proxy-aware client identity must be deliberately configured before deploying behind a reverse proxy.
- Android privacy notice, enrolment, certificate pinning decision, and automatic-SMS/Play-policy route remain open in the integration guide.

### Known issues, TODOs, and bugs

- The README documents historic provider bugs that were fixed (Web Risk malformed success body, half-open breaker trial release, invalid `Retry-After`, deeply nested JSON parsing). Their regression tests are present by filename/content, but they were not executed here.
- A complete runtime TODO/FIXME triage could not be performed because repository search/test execution was blocked in the current sandbox. The documented not-done items above are confirmed from the README and integration docs.
- No live API/model integration or calibration should be represented as operational.

## 6. Recommended fixes, in order

1. **Establish a restorable backup outside the working source tree.** The requested backup is not present/verified from this review; create and verify it before any source changes.
2. **Restore an isolated test environment** from `requirements-dev.txt` without changing production dependency manifests; record exact Python and package versions.
3. **Run the telemetry test alone**, record its traceback and runtime FastAPI telemetry state, resolve only against the pinned stack, then run the full suite and record passed/failed/skipped counts.
4. **Correct vacuous security-test assertions** and add focused tests proving the intended validation-error redaction and other currently unasserted conditions.
5. **Run the contract export check** and the full fake-transport suite; preserve the current API contract and scoring defaults unless a verified defect requires a separate reviewed change.
6. **Before production**, configure TLS, trusted proxy handling, shared rate/quota state if horizontally scaled, monitoring, and load testing.
7. **Before any ML activation**, complete provenance, extractor parity, feature-distribution, pinned training-version, and real-data evaluation work described in the URL ML plan; keep it disabled until an explicit reviewed activation.
8. **Before Android release**, implement the client, secure token enrolment/storage, privacy notice, API error/version handling, and Play-policy review.

## Verification evidence and limitations

- Source/doc findings above are based on direct reads of the linked repository files.
- The initial inventory enumerated the backend package, tests, contracts, calibration data, requirements, and docs.
- A Python test command failed because `pytest` was not installed in the invoked Python 3.11 environment.
- VS Code test discovery reported no tests available and explicitly did not run tests.
- The shell could not start because the Windows sandbox backend is unsupported in this environment. No project backup could therefore be produced, and no isolated environment could be set up or verified.
- No live third-party API calls, model loads, or changes to existing source code were made.
