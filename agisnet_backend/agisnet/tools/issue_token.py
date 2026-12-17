"""Mint an app token for one install:  python -m agisnet.tools.issue_token [--days 30] [--install-id ID]

Reads AGISNET_APP_TOKEN_SECRET from your environment / local .env (never from chat, never printed). The token is a credential:
it is written to stdout once, for you to hand to the app's secure storage; do not paste it into chat, logs or Git.
"""
from __future__ import annotations

import argparse
import sys

from ..api.auth import issue_token
from ..core.settings import Settings


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Issue an AgisNet app token")
    ap.add_argument("--days", type=int, default=30, help="validity in days (1-400)")
    ap.add_argument("--install-id", default=None, help="22-character id to reuse; omitted = new random id")
    args = ap.parse_args(argv)
    settings = Settings()
    if not settings.auth_configured():
        print("AGISNET_APP_TOKEN_SECRET (>= 32 characters) is not set in your environment or .env", file=sys.stderr)
        return 2
    if not 1 <= args.days <= 400:
        print("--days must be between 1 and 400", file=sys.stderr)
        return 2
    try:
        token, claims = issue_token(settings.app_token_secret, ttl_seconds=args.days * 86_400, install_id=args.install_id)  # type: ignore[arg-type]
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"install_id: {claims.install_id}")
    print(f"expires_at_unix: {claims.expires_at}")
    print(f"token: {token}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
