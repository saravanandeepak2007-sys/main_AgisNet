"""One-shot Gmail watch and retention maintenance; invoke from a private scheduled worker."""
from __future__ import annotations

from ..core.settings import get_settings
from .crypto import EmailTokenCipher
from .database import create_database_engine, create_session_factory
from .service import GmailEmailService, config_from_settings


def main() -> None:
    settings = get_settings()
    if not settings.gmail_integration_configured():
        raise SystemExit("Gmail integration configuration is incomplete")
    config = config_from_settings(settings)
    engine = create_database_engine(settings.database_url.get_secret_value())
    service = GmailEmailService(
        create_session_factory(engine),
        EmailTokenCipher.from_settings(settings),
        config,
    )
    reconciled = service.sync_all_connected()
    watches = service.renew_due_watches_report()
    revoked = service.retry_pending_revocations()
    purged = service.purge_expired_local_data()
    print(f"Gmail maintenance complete: renewed_watches={watches['renewed']} "
          f"watch_renewal_failures={watches['failed']} reconciled={reconciled['succeeded']} "
          f"sync_failures={reconciled['failed']} revocations_completed={revoked} purged={sum(purged.values())}")
    if watches["failed"] or reconciled["failed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
