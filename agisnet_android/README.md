# AgisNet Android

Android client scaffold for the existing AgisNet FastAPI backend. The app uses Kotlin, Jetpack Compose, a small ViewModel/data layer, Ktor, and the backend's v1 contract.

## Backend connection

- Debug builds default to `http://10.0.2.2:8000` for an Android Emulator while the backend listens on `127.0.0.1:8000`.
- Set the Gradle property `agisnetBackendUrl` to choose a configured default base URL, for example `-PagisnetBackendUrl=https://your-service.onrender.com`.
- Production/release builds accept HTTPS URLs only. The configured URL is a base URL (no API path); analysis uses `/v1/analyze`.
- Configure an operator-issued `agt1...` install token in Settings. The backend has no app enrollment endpoint; the app does not mint or bypass tokens.
- The token is encrypted using AES-GCM with a non-exportable Android Keystore key. It is never stored in source code or `BuildConfig`.
- A user taps **Analyse message** to submit text. The message is cleared from the app state after submission and is not written to local storage or logs.
- API errors, offline state, missing/invalid authentication, malformed responses, and version mismatches never produce a LOW/safe result.

## Build and tests

Prerequisites: JDK 21 (Android Studio bundled JBR works), Android SDK Platform 36 (base platform; this app does not use extension-specific APIs), and Android Build Tools compatible with the Android Gradle Plugin.

From `agisnet_android`:

```powershell
.\gradlew.bat testDebugUnitTest
.\gradlew.bat assembleDebug
```

After the Render service is deployed, build with its actual HTTPS URL:

```powershell
.\gradlew.bat testDebugUnitTest assembleDebug -PagisnetBackendUrl=https://your-service.onrender.com
```

The URL is not a secret. Do not pass an install token or backend signing secret as a Gradle property.

The debug APK output path is `app\build\outputs\apk\debug\app-debug.apk`.

The API integration tests use an offline Ktor mock engine with synthetic responses. They verify serialization, bearer-header use, response version checking, and conservative handling of backend errors/unknown risk levels; they do not call the real backend.

## Verification limitation

The project targets Android API 36 and sets `compileSdkExtension` to `0` because the app uses no extension-specific APIs. The required base SDK platform must be present locally; no live backend integration has yet been verified.
