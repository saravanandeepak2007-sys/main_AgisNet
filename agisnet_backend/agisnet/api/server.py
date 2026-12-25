"""Launcher: ``python -m agisnet.api.server``. Local runs use loopback; deployed environments bind to all interfaces.

This server does NOT terminate TLS.

Run it behind a TLS-terminating reverse proxy if it must be reachable from a phone. uvicorn's access log is OFF (it records
request lines) and its own logging config is not used: records flow through the redacting logger from Step 1.
"""
from __future__ import annotations

import logging
import os


def resolve_server_host(
    configured_host: str, environment: str, render_port: str | None = None
) -> str:
    if environment in {"prod", "staging"} or render_port is not None:
        return "0.0.0.0"
    return configured_host


def resolve_server_port(configured_port: int) -> int:
    """Prefer Render's assigned port while preserving the configured local default."""
    raw_port = os.environ.get("PORT")
    if raw_port is None:
        return configured_port
    try:
        port = int(raw_port)
    except ValueError:
        raise ValueError("PORT must be an integer between 1 and 65535") from None
    if not 1 <= port <= 65535:
        raise ValueError("PORT must be an integer between 1 and 65535")
    return port


def main() -> None:
    import uvicorn

    from ..core.logging_setup import configure_logging
    from ..core.settings import get_settings
    from .app import create_app

    settings = get_settings()
    configure_logging(settings)
    log = logging.getLogger("agisnet.api.server")
    host = resolve_server_host(settings.api_host, settings.env, os.environ.get("PORT"))
    if not settings.auth_configured():
        log.warning("AGISNET_APP_TOKEN_SECRET (>= 32 chars) is not set: every analysis request will be refused with 503")
    if host not in ("127.0.0.1", "::1", "localhost"):
        log.warning("API is bound to a non-loopback address; terminate TLS in a reverse proxy in front of it")
    uvicorn.run(create_app(settings), host=host, port=resolve_server_port(settings.api_port),
                access_log=False, log_config=None,
                server_header=False, proxy_headers=False, timeout_keep_alive=5, limit_concurrency=100)


if __name__ == "__main__":
    main()
