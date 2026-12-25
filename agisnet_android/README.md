# AgisNet Android

Android client scaffold for the existing AgisNet FastAPI backend. The app uses Kotlin, Jetpack Compose, a small ViewModel/data layer, Ktor, and the backend's v1 contract.

## Backend connection

- Builds default to the production API at `https://main-agisnet.onrender.com`.
- For local Android Emulator development, override the Gradle property with `-PagisnetBackendUrl=http://10.0.2.2:8000`.
- Production/release builds accept HTTPS URLs only. The configured URL is a base URL (no API path); analysis uses `/v1/analyze`.
- Configure an operator-issued `agt1...` install token in Settings. The backend has no app enrollment endpoint; the app does not mint or bypass tokens.
- The token is encrypted using AES-GCM with a non-exportable Android Keystore key. It is never stored in source code or `BuildConfig`.
- A user taps **Analyse message** to submit text. Submitted message text and results are saved in the local **Saved checks** inbox until deleted; SMS sender details stay on-device and are never sent to the backend.
- **Automatic SMS Protection** is opt-in. The app requests `RECEIVE_SMS` only after the user turns it on, does not request `READ_SMS`, stores incoming messages in the local Room inbox, and schedules analysis with WorkManager. The broadcast receiver performs no network requests.
- Notifications are sent only for completed Suspicious/Threat results, contain no SMS text or sender, and open the local message detail.
- On Android 13+, notification permission is requested separately. If it is denied, analysis may run but alert delivery is unavailable.
- API errors, offline state, missing/invalid authentication, malformed responses, and version mismatches never produce a LOW/safe result.

## Offline analysis

- Manual text and user-shared content use the on-device rules when Android confirms the device is offline. A network transport failure or unavailable backend also falls back to local rules; authentication and other backend errors remain visible.
- Opted-in incoming SMS is stored locally and processed by WorkManager without a network constraint. The worker uses local rules when offline and falls back locally if the online request loses connectivity.
- QR decoding and payload classification run on the device. QR destinations are never opened for analysis.
- Local rules do not use server APIs or reputation feeds. A result with no local indicators is not a safety guarantee and cannot establish sender or domain reputation.

## Build and tests

Prerequisites: JDK 21 (Android Studio bundled JBR works), Android SDK Platform 36 (base platform; this app does not use extension-specific APIs), and Android Build Tools compatible with the Android Gradle Plugin.

From `agisnet_android`:

```powershell
.\gradlew.bat testDebugUnitTest
.\gradlew.bat assembleDebug
```

To override the configured default for another backend:

```powershell
.\gradlew.bat testDebugUnitTest assembleDebug -PagisnetBackendUrl=https://your-service.onrender.com
```

The URL is not a secret. Do not pass an install token or backend signing secret as a Gradle property.

The debug APK output path is `app\build\outputs\apk\debug\app-debug.apk`.

The API integration tests use an offline Ktor mock engine with synthetic responses. They verify serialization, bearer-header use, response version checking, and conservative handling of backend errors/unknown risk levels; they do not call the real backend.

Automatic SMS reception and Android Keystore use require physical-device verification. SMS permission availability and Google Play policy eligibility depend on the app's distribution model and must be reviewed before Play publication.

## Verification limitation

The project targets Android API 36 with compile SDK extension 19. A successful health/readiness check does not verify authenticated analysis; the live authenticated API and Android-to-Render flow still require an operator-issued token to test.
