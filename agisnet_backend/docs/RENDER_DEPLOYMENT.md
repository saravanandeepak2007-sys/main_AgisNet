# Render deployment

The root `render.yaml` describes the existing FastAPI service. In Render, create a
**Blueprint** for this repository and deploy the `main` branch. The Blueprint uses:

- Root directory: `agisnet_backend`
- Runtime: Python 3.11.9 (`.python-version`)
- Build command: `pip install -r requirements.txt`
- Start command: `python -m agisnet.api.server`
- Health check: `GET /health`

The launcher binds to `0.0.0.0` and uses Render's assigned `PORT`; locally it continues
to use `AGISNET_API_PORT` (default `8000`). Render terminates public TLS, so Android must
connect to the service's actual `https://<service-name>.onrender.com` URL. Do not guess
that hostname; copy it from the created service's dashboard.

## Environment

The Blueprint sets these non-secret production values:

| Variable | Value | Purpose |
|---|---|---|
| `AGISNET_ENV` | `prod` | Enables production guards |
| `AGISNET_LOG_LEVEL` | `INFO` | Prevents debug logging in production |
| `AGISNET_API_HOST` | `0.0.0.0` | Makes the service reachable by Render's proxy |
| `AGISNET_URL_ML_ENABLED` | `false` | Keeps the currently unwired URL-ML provider disabled |

Set `AGISNET_APP_TOKEN_SECRET` in Render's secret environment-variable prompt. It must
be the same secret used by the trusted operator's token issuer and at least 32 characters.
Do not put it in this repository, Android resources, or Gradle properties. If rotating
the secret, issue new install tokens because existing tokens will no longer validate.

Render supplies `PORT`; do not hardcode a public port. No database or model artifacts are
required by the current service. URL-ML is structural only: no model is loaded or run.

These provider credentials are optional and should be added only when their use is
approved and configured:

- `AGISNET_VIRUSTOTAL_API_KEY`
- `AGISNET_WEB_RISK_API_KEY`
- `AGISNET_URLHAUS_AUTH_KEY`
- `AGISNET_URLSCAN_API_KEY`

Without a provider credential, the existing service reports that provider as
unconfigured. No CORS middleware is added; the Android application is a native client
and does not require browser cross-origin access.

## Dashboard steps

1. In Render, choose **New + → Blueprint** and connect
   `saravanandeepak2007-sys/main_AgisNet` on branch `main`.
2. Review the `agisnet-backend` web service settings from `render.yaml`. Choose a plan
   appropriate for the expected availability and cold-start behavior; no paid plan is
   assumed here. A sleeping free service may cold-start longer than the Android client's
   current request timeout, so choose an always-on plan if that delay is unacceptable.
3. Enter `AGISNET_APP_TOKEN_SECRET` as a secret environment value. Use the existing
   operator secret if preserving already-issued tokens; otherwise generate a new strong
   value securely and reissue the Android install token. Never share the secret.
4. Deploy and wait for Render's health check to pass. Copy the exact HTTPS service URL
   displayed in its dashboard.
5. Verify `GET /health` and `GET /ready` on that URL. `/v1/status` and `/v1/analyze`
   additionally require an operator-issued Bearer install token.
6. Android builds currently default to the configured production service URL. From `agisnet_android`, run:

   ```powershell
   .\gradlew.bat testDebugUnitTest lintDebug assembleDebug
   ```

   To target another service, override `agisnetBackendUrl` with its exact HTTPS base URL.
   The URL is not a secret; never pass a token or signing secret as a Gradle property.

## Operator token

The operator must run the existing issuer in a trusted local backend environment with
the same `AGISNET_APP_TOKEN_SECRET` configured:

```powershell
cd agisnet_backend
python -m agisnet.tools.issue_token --days 30
```

The issuer prints the install token once. Enter that token in the Android app's
connection settings; it is stored by the app's existing Android Keystore-backed store.
The deployment is not considered live until the public authenticated API requests and
the Android client are tested against the actual Render service.

## Verification boundary

This repository configuration does not create a Render account, service, secret, or
public URL. Deployment and authenticated API verification require an authorized Render
dashboard action, the actual service URL, and an operator-issued install token. The
Android build's production base URL is configured in `agisnet_android/app/build.gradle.kts`;
local emulator builds can override it with `-PagisnetBackendUrl=http://10.0.2.2:8000`.
