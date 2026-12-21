# Gmail integration

## Current boundary

The Gmail integration is disabled until all required `AGISNET_*` values are configured. The app does not contain a Google client secret or Gmail refresh token. OAuth is a backend authorization-code flow; the app starts it with its existing AgisNet install token, opens Google consent in the browser, then refreshes its authenticated connection list after the callback. Google passwords are never requested.

For Google API, OAuth consent, callback, Pub/Sub topic/subscription, push identity and environment setup, see [GMAIL_GOOGLE_CLOUD_SETUP.md](GMAIL_GOOGLE_CLOUD_SETUP.md). Future infrastructure, backup, rotation, monitoring and deployment requirements are in [GMAIL_PRODUCTION_RUNBOOK.md](GMAIL_PRODUCTION_RUNBOOK.md).

Gmail access consent and consent for AgisNet cloud analysis are separate. OAuth grants read-only Gmail access. Sync defaults to storing message metadata only. Bodies are fetched for AgisNet analysis only after the user separately enables cloud analysis. Attachments are never fetched. The integration never opens URLs.

The Gmail Android UI decodes the backend `analysis_result` fields it receives (risk score/level, confidence, coverage, summary, reasons, recommended actions, and provider statuses) and ignores unknown additive fields. The current backend risk-level contract is `low`, `medium`, or `high`; Android displays low as “Low risk”, never “Safe”. Unknown values such as `critical` remain unclassified because the current backend contract does not emit them. The API does not provide a separate analysis timestamp or structured suspicious-URL list, so the UI does not invent either.

## Local PostgreSQL setup

1. Install PostgreSQL locally (version 15 or later is recommended) and create a dedicated development database and user.
2. Set environment variables in the local process or an ignored `agisnet_backend/.env` file. Do not put secrets in source control.
3. Generate an encryption key:

   ```powershell
   python -c "from agisnet.email.crypto import EmailTokenCipher; print(EmailTokenCipher.generate_key())"
   ```

4. Set `AGISNET_DATABASE_URL` to a URL-encoded PostgreSQL connection string using `postgresql+psycopg://...`.
5. Configure the Google OAuth client ID, client secret, exact redirect URI, Pub/Sub audience, expected Pub/Sub service account, and public webhook URL in Google Cloud and local environment settings. Do not use production credentials for development.
6. Apply the local schema migration only to the local development database:

   ```powershell
   cd agisnet_backend
   python -m alembic upgrade head
   ```

Tests use temporary SQLite databases and mocked OAuth, Gmail, and Pub/Sub services. They do not need PostgreSQL or Google credentials.

For actual PostgreSQL dialect, constraint, ORM, encryption and rollback verification, use the opt-in test below against a dedicated disposable local database. SQLite tests do not prove PostgreSQL compatibility.

### PostgreSQL integration test

Install PostgreSQL locally, then use a local administrator connection to create a dedicated role and database (replace the password with a local-only value):

```sql
CREATE ROLE agisnet_gmail_test LOGIN PASSWORD '<local-only-password>';
CREATE DATABASE agisnet_gmail_test_local OWNER agisnet_gmail_test;
```

The test refuses remote hosts and database names without the `agisnet_gmail_test` prefix. It runs Alembic downgrade/upgrade, inspects PostgreSQL constraints and indexes, runs ORM CRUD and encrypted-field checks, checks uniqueness and foreign-key failures, exercises rollback, and downgrades the test schema again.

Set the connection URL in PowerShell with URL-encoded credentials and run:

```powershell
$env:AGISNET_TEST_POSTGRES_URL = "postgresql+psycopg://agisnet_test:<encoded-password>@127.0.0.1:5432/agisnet_gmail_test_local"
python -m pytest -q tests/test_email_postgresql.py
Remove-Item Env:AGISNET_TEST_POSTGRES_URL
```

If `AGISNET_TEST_POSTGRES_URL` is absent, pytest reports the PostgreSQL integration test as skipped. That is a missing verification environment, not a PostgreSQL pass.

## Tables

- `gmail_connections`: install/account mapping, AES-GCM encrypted refresh token, granted scopes, status, consent, Gmail history cursor/page token, initial inbox page token, watch expiry and sync timestamps.
- `gmail_oauth_states`: hashed one-time state, install binding, encrypted PKCE verifier, expiry and consumption timestamp.
- `gmail_webhook_events`: Pub/Sub message ID uniqueness and delivery status for deduplication.
- `gmail_message_records`: unique Gmail message IDs and minimal metadata; no body or attachment columns.

Encryption keys are external to the database. New ciphertext is versioned with a key ID; existing unversioned ciphertext remains readable with the `legacy` key. Rotation uses the resumable, batched job documented in [GMAIL_PRODUCTION_RUNBOOK.md](GMAIL_PRODUCTION_RUNBOOK.md). Keep old keys until a dry run and apply verification report zero pending fields and backups no longer depend on retired versions. Losing an unbacked key makes stored refresh tokens unusable.

## Local verification

```powershell
python -m pytest -q tests/test_email_database.py tests/test_email_crypto.py tests/test_email_service.py tests/test_email_routes.py
python -m pytest -q tests/test_email_postgresql.py
python -m alembic upgrade head
python -m alembic downgrade base
```

Run migrations only against a local/test database. The project does not run migrations automatically at application startup.

## Production requirements (not provisioned by this change)

- Managed PostgreSQL with TLS, private network access, backups, least-privilege DB user, retention/cleanup jobs, and monitoring.
- A dedicated KMS or secret manager for the 32-byte token-encryption key and Google OAuth client secret. These must not live in the database or Android APK.
- Google OAuth consent-screen configuration and approval for the restricted Gmail read scope before public use.
- Cloud Pub/Sub topic/subscription permissions for Gmail notifications, HTTPS push delivery, OIDC token audience/service-account validation, and operational alerting.
- A scheduled worker to renew Gmail watches, reconcile every connection through the History API to recover missed Pub/Sub deliveries, retry failed Google token revocations, and clean up retained data. A web process alone does not guarantee scheduled work.
- Public HTTPS OAuth callback and Pub/Sub webhook URLs, plus rate limiting and request-size limits at the edge.
- Data retention, user disconnect/deletion workflows, privacy notice, and provider-policy review.

No Render service, database, OAuth client, Pub/Sub topic, or production migration is created or modified by this repository change.
