# Android integration guide (for Step 10)

This is guidance for the app, not Android code. Step 9 defines the contract; Step 10 builds the app. Read `docs/API_CONTRACT.md` first.

## The rules the app must follow

1. **Never treat a failure as safe.** A network error, timeout, 5xx, 401, 429, an unreadable response or an unknown contract major version means *no verdict*. Show "could not check this message", not "safe".
2. **Never show "safe" or "100% secure".** Low means "no threat found" at the stated confidence. Use `low_risk_assurance` and `confidence_level` to word it. Suggested wording: Low with `reasonable` assurance, "No threat found by the checks we ran"; Low with `limited`/`none`, "We could not check this message fully".
3. **Show score and confidence separately.** A Low score with low confidence is not good news.
4. **Do not log, persist or analytics-track the message text, the links, the sender or the token.** Not in logcat, not in crash reports, not in an offline queue. If analysis fails, drop the text from memory and ask the user to try again.
5. **Send only the documented request fields.** Unknown fields return 422.
6. **Ignore unknown response fields; tolerate unknown enum values and error codes** (most cautious known value).
7. **Branch on `code` and enum values**, never on `message` or `title` text.

## Token handling

- The token authorises the app install. Store it encrypted with AES-GCM using a non-exportable Android Keystore key; persist only the ciphertext in private app preferences. Never place it in source code, `BuildConfig` or the APK.
- Do not put it in a URL or log it. Send it only in the `Authorization: Bearer` header.
- On `401 unauthorized`, stop and obtain a new token. Do not retry in a loop (repeated failures are rate limited per client address).
- There is no self-service enrollment endpoint: today the operator mints tokens by hand, and the user enters the token in the app's connection settings.
- No API key for Google Web Risk, VirusTotal, URLhaus or urlscan.io ever goes into the app. They live only in the backend `.env`.

## Transport

- HTTPS only. The backend does not terminate TLS itself: a reverse proxy in front must. Set `usesCleartextTraffic="false"` and a network security config that disallows cleartext.
- Consider certificate pinning to the backend's public key (with a backup pin and a rotation plan; a wrong pin locks every user out).
- No CORS: the API is for the native app, not for browsers.

## Timeouts and retries (also in the OpenAPI `x-agisnet-client-guidance`)

| Setting | Value | Why |
|---|---|---|
| Connect timeout | 5 s | |
| Read timeout | 15 s | The server's own analysis budget is 8 s; leave margin |
| Max retries | 2 | Analysis is idempotent and stores nothing, so repeating is safe |
| Retry on | `rate_limited`, `busy`, `auth_not_configured`, `internal_error`, network errors, timeouts | |
| Backoff | 1 s base, 30 s cap, with jitter; **honour `Retry-After`** | |
| Never retry | any 4xx other than 429 | The same request will fail the same way |

## Suggested flows

**Manual check (Share or paste):** receive text from the share intent, call `/v1/analyze` with `kind` `sms` or `text`, show the result card (level, reasons, recommended actions), then drop the text from memory.

**Automatic SMS protection** (later in Step 10; Google Play's SMS permission policy applies): the app is a default-SMS-handler or uses a permitted alternative. Analyse each incoming message only after the user has opted in, show a notification with level and one line, and keep nothing. Analysis requires a network call, so on failure show "could not check" rather than nothing.

**Startup:** call `/v1/status` once per session to read `max_message_chars` and `contract_version`. If the major version is not 1, disable analysis and prompt for an update.

**On every response** (success and error, including a 500) read `X-AgisNet-Api-Version` and `X-AgisNet-Contract-Version`. If the API version is not `1`, stop trusting the body: show "could not check this message" and prompt for an update. A higher *minor* contract version (for example `1.1`) is normal: it only adds fields, so ignore fields you do not know and treat unknown enum values or error codes as "unknown", never as safe. A response with no version headers did not come from this backend (a proxy or captive portal, say), so treat it as a failed check too.

## Displaying a result

- Level colour and wording from `risk_level`, never from the number alone.
- List `reasons` in order; use `title` and `message` for display text (they are written for end users).
- Show `recommended_actions` as the next steps.
- A small "details" view may list `provider_statuses`: show answers as such, and every "no answer" verdict as "could not be checked", `skipped_privacy` as "not checked, to protect your privacy".
- Offer "report a problem" that sends only the `x-request-id`, never the message.

## Kotlin model sketch (illustration only; generate real types from `contracts/openapi.v1.json`)

```kotlin
@Serializable data class AnalyzeRequest(val text: String, val kind: String = "sms", val sender: String? = null)

@Serializable data class AnalysisResult(
    @SerialName("contract_version") val contractVersion: String = "1.0",
    @SerialName("risk_score") val riskScore: Int,
    @SerialName("risk_level") val riskLevel: String,            // keep as String: unknown values must not crash
    val confidence: Double,
    @SerialName("confidence_level") val confidenceLevel: String,
    val coverage: Coverage,
    @SerialName("primary_category") val primaryCategory: String? = null,
    val reasons: List<Reason> = emptyList(),
    val summary: String,
    @SerialName("recommended_actions") val recommendedActions: List<String> = emptyList(),
    @SerialName("provider_statuses") val providerStatuses: List<ProviderStatus> = emptyList(),
    @SerialName("low_risk_assurance") val lowRiskAssurance: String? = null,
)
// Configure the JSON parser with ignoreUnknownKeys = true and coerceInputValues = true.
```

Map `riskLevel` to your own enum with an explicit `UNKNOWN` that renders as the most cautious level.

## Not decided yet (needs the owner)

Token enrolment flow, certificate pinning, the Play-policy route for automatic SMS, the app's privacy notice text, and whether the backend will be hosted by you or by a provider. None of these is built in Step 9.
