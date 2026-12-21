# Gmail integration production preparation runbook

This is a future operational checklist, not deployment approval. No production service, database, secret, OAuth client, or Pub/Sub resource is created by this document.

## Current implementation limits

- The API loads configuration from process environment or the ignored local `.env` file. A production secret manager is **not integrated**; the hosting platform must inject secrets securely until a reviewed provider adapter is implemented.
- `EmailTokenCipher` now writes versioned AES-256-GCM envelopes with key IDs and reads both the original unversioned format and versioned formats for keys present in its keyring. Configure the original key as `legacy` during transition. Re-encryption covers refresh tokens, account email, sender, subject, and live PKCE verifier ciphertext; it recomputes keyed account fingerprints. Keep every old key available until the dry run reports zero pending fields, the apply job verifies zero remaining fields, and backup/restore checks pass. The job commits bounded batches and can be safely rerun after interruption. Keep all keys in the keyring to roll back; set the prior key ID active and rerun the job to re-encrypt backwards. Never discard a key while any ciphertext or recoverable backup may still depend on it.
- No real Gmail inbox, Google OAuth credential, or production database has been used for verification.

## Infrastructure and access controls

1. Provision a managed PostgreSQL instance only through a separately approved infrastructure change.
2. Require TLS certificate verification for all database connections. Use private networking/firewall rules so only the API and maintenance worker can reach PostgreSQL. Do not expose the database publicly.
3. Use a dedicated least-privilege database role. Grant only the schema/table permissions needed by the API and the migration role; use a separate migration identity where supported.
4. Enable encrypted backups, point-in-time recovery, retention policy, restore monitoring, and a documented restore drill. Keep the application encryption key backed up separately from database backups.
5. Set bounded connection pools and monitor pool exhaustion, connection errors, database storage, locks, and replication/backup health.

## Secrets and OAuth

1. Store the 32-byte email encryption key and Google OAuth client secret in an approved secret manager. Inject them only into the API and maintenance worker at runtime; never into Android, build output, logs, or database rows.
2. Restrict secret access to the minimum runtime identities. Audit reads and rotate the Google client secret according to the chosen manager's procedure.
3. Do not rotate the email encryption key in place. Implement and test versioned encryption/dual-read/re-encryption before a rotation. Retain old key versions until all ciphertext has been migrated and restore tests pass.
4. Complete Google OAuth restricted-scope verification and any required security assessment before external users are enabled. Use the narrow `gmail.readonly` scope only.
5. Register the exact HTTPS callback `/v1/email/oauth/callback`. Restrict callback and webhook access at the edge, use HTTPS, redact query strings in proxy access logs, and configure request-size/rate limits.
6. Keep Gmail access consent distinct from cloud-analysis consent. Never fetch attachments. Show clear deletion/retention terms and explain that cloud analysis sends selected message text to the backend only after the second consent.
7. Before enabling cloud analysis, verify and enforce the data-use and retention terms for every configured analysis provider. Email content must not be used for model training; if that cannot be guaranteed by provider configuration and contract, keep cloud analysis disabled. User consent alone does not establish a no-training guarantee.
8. For key rotation, configure `AGISNET_EMAIL_TOKEN_ENCRYPTION_KEYS` as a comma-separated `key-id=base64-key` ring and set `AGISNET_EMAIL_TOKEN_ENCRYPTION_ACTIVE_KEY_ID` to an ID in that ring. During the first migration from the old setting, retain `AGISNET_EMAIL_TOKEN_ENCRYPTION_KEY` as the legacy key or include it under the `legacy` ID. The ring is secret material and must be injected through the approved secret manager/runtime channel.

### Encryption-key rotation procedure

1. Back up the database and all key versions through the approved secure backup process. Test restoration with synthetic data first.
2. Add the new key to the keyring while retaining the existing `legacy` key. Choose a unique active key ID. Do not run the job with only the new key configured.
3. Run `python -m agisnet.email.key_rotation` to report the aggregate number of fields not using the active key. This is a read-only dry run.
4. In an approved maintenance window, run `python -m agisnet.email.key_rotation --apply`. The job updates bounded row batches, verifies each new ciphertext before commit, recomputes account fingerprints when account ciphertext changes, and can resume safely after interruption.
5. Run the dry run again and require `pending_fields=0`. Confirm application reads and revocation retries, and verify a restore against the matching key ring.
6. Keep old key versions until backup retention and restore obligations have expired. A failed migration can roll back by retaining the entire keyring, selecting the previous active key ID, and applying re-encryption again.

The job does not remove old key versions or run automatically at application startup. Its `--apply` mode writes encrypted database fields and requires an explicitly controlled invocation.

## Pub/Sub and Gmail maintenance

1. Grant Gmail's Pub/Sub publisher identity permission only on the dedicated topic.
2. Use an authenticated HTTPS push subscription with a dedicated service account and exact audience. Grant the Pub/Sub service agent token-creation rights on that identity. Confirm the endpoint verifies signed JWT, audience, verified email, and exact service-account email.
3. Run `python -m agisnet.email.maintenance` as a private scheduled worker, not as an unauthenticated web endpoint. Run it at least daily so watches renew before Gmail's seven-day maximum; set an alert if due watches are not renewed.
4. The maintenance command also reconciles all connected mailboxes via Gmail History API, retries pending revocations, and purges expired local metadata. Alert on repeated `sync_failures`, `reauth_required`, and long-lived `revocation_pending` states.
5. Use concurrency limits and rate-aware retry policy if the number of connections grows. Avoid logging mailbox addresses, message IDs, message content, OAuth tokens, or webhook payloads. Logs and metrics should use aggregate counts and fixed status codes only.

## Retention, deletion, and recovery

- Confirm the configured `AGISNET_EMAIL_SYNC_RETENTION_DAYS` meets the approved privacy policy. Verify a scheduled purge and deletion request against synthetic or authorized test data.
- Disconnect deletes local message and webhook records and requests Google token revocation. Failed revocations remain retryable; alert on their age and preserve the encrypted token only as long as needed to retry.
- User deletion clears OAuth state and associated message/event records. A pending remote revocation necessarily retains the encrypted refresh token until retry succeeds; make this state clear in product and operational messaging.
- Database restore must restore a matching encryption-key version. Test restore with synthetic ciphertext before any migration or key rotation.
- Keep database backups and audit records free of plaintext message bodies and credentials. Review provider logs, reverse-proxy logs, error reporting, traces, and crash reporting for accidental payload capture.

## Deployment and migration sequence

1. Obtain separate approval for production infrastructure, credentials, OAuth scope approval, and deployment.
2. Validate migrations against the target PostgreSQL major version in a staging environment. Take and verify a pre-migration backup.
3. Run `python -m alembic upgrade head` as a one-shot migration job with the migration role. Application startup intentionally does not run migrations.
4. Deploy the API with Gmail disabled until every required `AGISNET_*` setting and secret is present. Then enable the integration in a staged, limited rollout.
5. Deploy the maintenance command as a separately scheduled private job. Verify renewal, reconciliation, revocation retry, retention, database alerts, and redacted logs.
6. Rollback requires a code rollback and an explicitly reviewed database plan. The current Alembic downgrade drops Gmail tables and their contents; do not use downgrade as a routine production rollback. Restore or forward-fix only under an approved recovery plan.
7. Run an authorized end-to-end test using a dedicated test mailbox only after Google approval and explicit test authorization. Synthetic tests alone do not establish Gmail end-to-end readiness.

## Monitoring checklist

- API error rate and latency for fixed Gmail status codes, without request/query/body logging.
- Watch expiration time-to-due and renewal failures.
- History reconciliation success/failure counts and repeated expired-cursor recoveries.
- Pub/Sub delivery failures, duplicate rates, retry/backoff, and subscription health.
- Pending revocation count/age, deletion completion, retention purge counts.
- PostgreSQL availability, TLS errors, connection-pool saturation, backups, and restore-test status.
- Secret-manager access failures and encryption/decryption failures, without logging ciphertext or account data.
