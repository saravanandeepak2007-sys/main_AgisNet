from types import SimpleNamespace

import pytest

from agisnet.email import maintenance


def test_maintenance_reports_watch_failures_and_exits_nonzero(monkeypatch, capsys):
    settings = SimpleNamespace(
        gmail_integration_configured=lambda: True,
        database_url=SimpleNamespace(get_secret_value=lambda: "synthetic-database-url"),
    )

    class FakeService:
        def sync_all_connected(self):
            return {"succeeded": 2, "failed": 0}

        def renew_due_watches_report(self):
            return {"renewed": 0, "failed": 1}

        def retry_pending_revocations(self):
            return 0

        def purge_expired_local_data(self):
            return {"messages": 0, "webhook_events": 0, "oauth_states": 0}

    monkeypatch.setattr(maintenance, "get_settings", lambda: settings)
    monkeypatch.setattr(maintenance, "create_database_engine", lambda url: object())
    monkeypatch.setattr(maintenance, "create_session_factory", lambda engine: object())
    monkeypatch.setattr(maintenance.EmailTokenCipher, "from_settings", lambda value: object())
    monkeypatch.setattr(maintenance, "config_from_settings", lambda value: object())
    monkeypatch.setattr(maintenance, "GmailEmailService", lambda sessions, cipher, config: FakeService())

    with pytest.raises(SystemExit) as error:
        maintenance.main()

    assert error.value.code == 1
    output = capsys.readouterr().out
    assert "renewed_watches=0" in output
    assert "watch_renewal_failures=1" in output
    assert "sync_failures=0" in output
    assert "synthetic-database-url" not in output
