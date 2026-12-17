"""Show the redactor and secure logger at work using FAKE secrets.

    python -m agisnet.tools.redaction_demo
"""
from __future__ import annotations

import io

from agisnet.core.logging_setup import configure_logging, get_logger
from agisnet.core.redaction import default_redactor
from agisnet.core.settings import Settings

FAKE_KEY = "FAKE-SECRET-KEY-1234567890abcdef"


def main() -> int:
    default_redactor.register_secret(FAKE_KEY)
    samples = [
        f"GET https://webrisk.googleapis.com/v1/uris:search?key={FAKE_KEY}&uri=http://x.example",
        "Authorization: Bearer abcdefghijklmnop1234567890",
        '{"api_key": "SuperSecretValue99", "x-apikey": "AnotherSecret77"}',
        "Dear customer your OTP is 482913. Call +91 98765 43210 or mail me@example.com",
        "Card 4111 1111 1111 1111 charged; Aadhaar 2345 6789 0123",
        "line one\nFAKE FORGED LOG LINE ERROR admin logged in",
        f"leaked literal {FAKE_KEY} inside a sentence",
        "Scan finished for 3 urls in 120 ms (fingerprint 9f2c41ab7d3e0c55)",
    ]
    buf = io.StringIO()
    settings = Settings(_env_file=None)
    configure_logging(settings, stream=buf)
    log = get_logger("demo")
    for s in samples:
        log.info("%s", s)
    print("=== BEFORE ===")
    for s in samples:
        print(repr(s))
    print("\n=== AFTER (what actually reaches the log) ===")
    print(buf.getvalue(), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
