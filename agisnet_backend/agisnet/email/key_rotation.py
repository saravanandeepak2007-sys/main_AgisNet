"""Resumable, batched re-encryption of stored Gmail ciphertexts."""
from __future__ import annotations

import argparse
import logging
from typing import Any, Callable

from sqlalchemy import Select, select
from sqlalchemy.orm import Session, sessionmaker

from ..core.settings import get_settings
from .crypto import EmailTokenCipher
from .database import create_database_engine, create_session_factory, normalize_database_url, validate_staging_database
from .models import GmailConnection, GmailMessageRecord, GmailOAuthState

log = logging.getLogger("agisnet.email.key_rotation")


def _reencrypt(value: bytes | None, associated_data: str, cipher: EmailTokenCipher) -> tuple[bytes | None, bool]:
    if value is None or not cipher.needs_rotation(value):
        return value, False
    plaintext = cipher.decrypt(value, associated_data=associated_data)
    replacement = cipher.encrypt(plaintext, associated_data=associated_data)
    if cipher.decrypt(replacement, associated_data=associated_data) != plaintext:
        raise ValueError("newly encrypted email data failed verification")
    return replacement, True


def _walk_batches(
    sessions: sessionmaker[Session],
    model: type,
    primary_key: Any,
    batch_size: int,
    process: Callable[[Session, Any], int],
) -> int:
    total = 0
    last_key: Any = None
    while True:
        with sessions.begin() as db:
            statement: Select = select(model)
            if last_key is not None:
                statement = statement.where(primary_key > last_key)
            rows = db.scalars(statement.order_by(primary_key).limit(batch_size).with_for_update()).all()
            if not rows:
                break
            for row in rows:
                total += process(db, row)
            last_key = getattr(rows[-1], primary_key.key)
    return total


def count_pending_email_reencryption(
    sessions: sessionmaker[Session], cipher: EmailTokenCipher, *, batch_size: int = 100,
) -> dict[str, int]:
    """Count ciphertext fields that do not use the active key; reads only."""
    if not 1 <= batch_size <= 1000:
        raise ValueError("batch size must be between 1 and 1000")
    counts = {"connections": 0, "oauth_states": 0, "message_fields": 0}
    for model, primary_key, fields, target in (
        (GmailConnection, GmailConnection.id, ("account_email_ciphertext", "refresh_token_ciphertext"), "connections"),
        (GmailOAuthState, GmailOAuthState.state_hash, ("code_verifier_ciphertext",), "oauth_states"),
        (GmailMessageRecord, GmailMessageRecord.id, ("sender_ciphertext", "subject_ciphertext"), "message_fields"),
    ):
        last_key: Any = None
        while True:
            with sessions() as db:
                statement: Select = select(model)
                if last_key is not None:
                    statement = statement.where(primary_key > last_key)
                rows = db.scalars(statement.order_by(primary_key).limit(batch_size)).all()
                if not rows:
                    break
                for row in rows:
                    counts[target] += sum(
                        value is not None and cipher.needs_rotation(value)
                        for value in (getattr(row, field) for field in fields)
                    )
                last_key = getattr(rows[-1], primary_key.key)
    return counts


def reencrypt_email_data(
    sessions: sessionmaker[Session], cipher: EmailTokenCipher, *, batch_size: int = 100,
) -> dict[str, int]:
    """Re-encrypt all stored Gmail values in committed batches, safe to resume after interruption."""
    if not 1 <= batch_size <= 1000:
        raise ValueError("batch size must be between 1 and 1000")

    def connections(db: Session, row: GmailConnection) -> int:
        changed = 0
        account, account_changed = _reencrypt(
            row.account_email_ciphertext,
            f"gmail-connection:{row.id}:account-email",
            cipher,
        )
        token, token_changed = _reencrypt(
            row.refresh_token_ciphertext,
            f"gmail-connection:{row.id}:refresh-token",
            cipher,
        )
        if account_changed:
            if account is None:
                raise ValueError("Missing encrypted account during key rotation")
            account_plaintext = cipher.decrypt(account, associated_data=f"gmail-connection:{row.id}:account-email")
            row.account_email_ciphertext = account
            row.account_email_fingerprint = cipher.fingerprint(account_plaintext, purpose="gmail-account")
            changed += 1
        if token_changed:
            row.refresh_token_ciphertext = token
            changed += 1
        return changed

    def oauth_states(db: Session, row: GmailOAuthState) -> int:
        value, changed = _reencrypt(
            row.code_verifier_ciphertext,
            f"gmail-oauth:{row.state_hash.hex()}",
            cipher,
        )
        if changed:
            row.code_verifier_ciphertext = value
            return 1
        return 0

    def messages(db: Session, row: GmailMessageRecord) -> int:
        changed = 0
        for field in ("sender_ciphertext", "subject_ciphertext"):
            associated_data = f"gmail-message:{row.connection_id}:{row.gmail_message_id}:{field.removesuffix('_ciphertext')}"
            value, updated = _reencrypt(getattr(row, field), associated_data, cipher)
            if updated:
                setattr(row, field, value)
                changed += 1
        return changed

    counts = {
        "connections": _walk_batches(sessions, GmailConnection, GmailConnection.id, batch_size, connections),
        "oauth_states": _walk_batches(sessions, GmailOAuthState, GmailOAuthState.state_hash, batch_size, oauth_states),
        "message_fields": _walk_batches(sessions, GmailMessageRecord, GmailMessageRecord.id, batch_size, messages),
    }
    remaining = count_pending_email_reencryption(sessions, cipher, batch_size=batch_size)
    if any(remaining.values()):
        raise RuntimeError("email encryption rotation verification found pending ciphertext")
    return counts


def main() -> None:
    parser = argparse.ArgumentParser(description="Inspect or rotate Gmail encryption keys in batches")
    parser.add_argument("--apply", action="store_true", help="apply the resumable re-encryption")
    parser.add_argument("--batch-size", type=int, default=100)
    args = parser.parse_args()

    settings = get_settings()
    if not settings.database_url:
        raise SystemExit("Gmail database configuration is incomplete")
    if settings.env == "staging":
        validate_staging_database(normalize_database_url(settings.database_url.get_secret_value()),
                                  settings.staging_database_host, settings.staging_database_name)
    cipher = EmailTokenCipher.from_settings(settings)
    engine = create_database_engine(settings.database_url.get_secret_value())
    try:
        sessions = create_session_factory(engine)
        if not args.apply:
            pending = count_pending_email_reencryption(sessions, cipher, batch_size=args.batch_size)
            print(f"Email encryption rotation dry run: pending_fields={sum(pending.values())}")
            return
        changed = reencrypt_email_data(sessions, cipher, batch_size=args.batch_size)
        log.info(
            "email encryption re-encryption completed connections=%d oauth_states=%d message_fields=%d",
            changed["connections"], changed["oauth_states"], changed["message_fields"],
        )
        print(
            "Email encryption re-encryption complete: "
            f"connections={changed['connections']} oauth_states={changed['oauth_states']} "
            f"message_fields={changed['message_fields']}"
        )
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
