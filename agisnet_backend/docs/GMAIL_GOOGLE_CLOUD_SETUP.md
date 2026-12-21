# Gmail Google Cloud setup

This guide creates the Google-side configuration for a **non-production test project**. It does not create cloud resources. Do not connect a personal mailbox. Use a purpose-made authorized test account only after an operator has completed approval and privacy review.

## 1. Create the project and enable APIs

In a dedicated Google Cloud project, enable:

- Gmail API
- Cloud Pub/Sub API

Keep the project isolated from production until the complete controlled test is approved.

## 2. Configure OAuth consent

In Google Auth Platform, configure the app name, support contact, developer contact, and authorized domains. Add the privacy policy and terms URLs required for the distribution model. Choose Internal only when every authorized user belongs to the same eligible Google Workspace organization; otherwise use External and keep the app in Testing while doing controlled setup.

Request only `https://www.googleapis.com/auth/gmail.readonly`. Google currently classifies this Gmail scope as **restricted**. Before public use, complete the applicable OAuth verification. Google says server-side storage or transmission of restricted-scope data can also require a security assessment. Review Google's current [Gmail scopes and verification guidance](https://developers.google.com/workspace/gmail/api/auth/scopes) and [restricted-scope verification requirements](https://developers.google.com/identity/protocols/oauth2/production-readiness/restricted-scope-verification).

Add only named, approved test accounts while the consent screen is in Testing. Never add a personal account as a convenience test account.

## 3. Create the OAuth client

Create an OAuth client with application type **Web application**. The client secret belongs only in the backend secret store/runtime configuration. Do not add it to Android resources, `BuildConfig`, source control, or an APK.

Register this exact redirect URI:

```text
https://<backend-host>/v1/email/oauth/callback
```

The backend configuration currently requires the callback path `/v1/email/oauth/callback` and the same HTTPS hostname as the configured webhook. Local development can use an HTTP localhost callback, but Gmail Pub/Sub delivery still needs an HTTPS endpoint. Google requires the OAuth `redirect_uri` to exactly match a URI registered on the client. See [OAuth 2.0 for web server applications](https://developers.google.com/identity/protocols/oauth2/web-server).

The implementation uses authorization code flow with PKCE S256, a short-lived one-time state value, and `access_type=offline`. Authorization and token exchange happen on the backend. The app opens the returned Google authorization URL in the browser and refreshes its connection list after the user returns.

## 4. Create Pub/Sub resources

1. Create a topic, for example `projects/<project-id>/topics/agisnet-gmail`.
2. Grant `gmail-api-push@system.gserviceaccount.com` the **Pub/Sub Publisher** role on that topic.
3. Create a push subscription on the topic. Set its endpoint to:

   ```text
   https://<backend-host>/v1/email/webhooks/gmail
   ```

4. Enable authenticated push. Select a dedicated push service account and set an explicit audience. Use that same exact audience and service account email in backend configuration.
5. Grant the Pub/Sub service agent `service-<project-number>@gcp-sa-pubsub.iam.gserviceaccount.com` permission to mint OIDC tokens for the push service account, typically `roles/iam.serviceAccountTokenCreator` on that account. The subscription creator also needs `iam.serviceAccounts.actAs` on the selected service account.

The backend verifies the token signature, audience, verified-email claim, and exact service-account email. Follow Google's [Gmail push notification setup](https://developers.google.com/workspace/gmail/api/guides/push) and [authenticated Pub/Sub push setup](https://cloud.google.com/pubsub/docs/authenticate-push-subscriptions). Gmail's `watch` API requires renewal at least every seven days; Google recommends daily renewal. Notifications can be delayed or dropped, so scheduled History API reconciliation is still required.

## 5. Backend configuration

Set these values only in an ignored local `.env` file for development or through the approved backend secret/configuration system in a controlled environment:

| Variable | Value |
| --- | --- |
| `AGISNET_DATABASE_URL` | Dedicated PostgreSQL test database URL using `postgresql+psycopg://`; URL-encode special username/password characters. |
| `AGISNET_EMAIL_TOKEN_ENCRYPTION_KEY` | Output of `EmailTokenCipher.generate_key()`; keep it outside PostgreSQL and Android. |
| `AGISNET_EMAIL_TOKEN_ENCRYPTION_KEYS` | Optional secret keyring for rotation, formatted `legacy=<base64-key>,next=<base64-key>`; keep all required old keys until verified re-encryption and backup retention finish. |
| `AGISNET_EMAIL_TOKEN_ENCRYPTION_ACTIVE_KEY_ID` | Key ID for new ciphertext writes; must exist in the configured keyring. Defaults to `legacy`. |
| `AGISNET_GOOGLE_OAUTH_CLIENT_ID` | Web application OAuth client ID. |
| `AGISNET_GOOGLE_OAUTH_CLIENT_SECRET` | Web application OAuth client secret, backend only. |
| `AGISNET_GOOGLE_OAUTH_REDIRECT_URI` | Exact registered HTTPS callback URI above. |
| `AGISNET_GOOGLE_PUBSUB_TOPIC` | Full topic name `projects/<project-id>/topics/<topic>`. |
| `AGISNET_GOOGLE_PUBSUB_AUDIENCE` | Exact audience configured on the push subscription. |
| `AGISNET_GOOGLE_PUBSUB_SERVICE_ACCOUNT` | Exact dedicated push identity email, ending in `.gserviceaccount.com`. |
| `AGISNET_EMAIL_WEBHOOK_PUBLIC_URL` | Public HTTPS webhook URI. Its hostname must match the OAuth callback hostname. |
| `AGISNET_EMAIL_MAX_MESSAGES_PER_SYNC` | Optional cap, default `100`, maximum `500`. |
| `AGISNET_EMAIL_SYNC_RETENTION_DAYS` | Optional metadata/event retention, default `30`. |

The existing `AGISNET_APP_TOKEN_SECRET` must also be configured for authenticated app endpoints. There is no secret-manager SDK integration in this repository yet; a deployment must inject values securely at runtime.

For the initial single-key setup, keep using `AGISNET_EMAIL_TOKEN_ENCRYPTION_KEY`. For a controlled rotation, configure a keyring containing the old key under `legacy` and the new key under a distinct ID, set the active ID to the new key, then follow the dry-run/apply/verify sequence in [GMAIL_PRODUCTION_RUNBOOK.md](GMAIL_PRODUCTION_RUNBOOK.md). Never paste key values into tickets, chat, or logs.

Generate a development encryption key from `agisnet_backend`:

```powershell
python -c "from agisnet.email.crypto import EmailTokenCipher; print(EmailTokenCipher.generate_key())"
```

Apply migrations only to the dedicated local/test database:

```powershell
python -m alembic upgrade head
```

## 6. Controlled verification sequence

Before using any authorized test mailbox, run all mock and synthetic Gmail tests. Then, only in a separately approved controlled test, verify OAuth browser handoff, initial metadata sync, a new message event, cloud analysis after separate consent, watch renewal, disconnect, and deletion. Record only synthetic identifiers and safe status codes. Never collect or attach mailbox content, credentials, or tokens to test reports.

The current automated suite uses synthetic data only. It does not prove real OAuth or Gmail end-to-end behavior.
