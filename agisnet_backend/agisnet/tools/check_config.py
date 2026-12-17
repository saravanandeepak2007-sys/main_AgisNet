"""Validate the configuration and print a SAFE summary (no secret values, ever).

    python -m agisnet.tools.check_config

Exit code 0 = valid, 2 = invalid configuration.
"""
from __future__ import annotations

import json
import sys

from pydantic import ValidationError

from agisnet.core.settings import BACKEND_ROOT, Settings, _activate


def main() -> int:
    try:
        settings = _activate(Settings())
    except ValidationError as exc:
        print("CONFIGURATION INVALID:", file=sys.stderr)
        for err in exc.errors(include_input=False, include_url=False):
            loc = ".".join(str(p) for p in err["loc"]) or "settings"
            print(f"  - {loc}: {err['msg']}", file=sys.stderr)
        return 2

    print(f"backend root : {BACKEND_ROOT}")
    print(f".env present : {(BACKEND_ROOT / '.env').is_file()}")
    print(json.dumps(settings.safe_summary(), indent=2))
    missing = [name for name, ok in settings.configured_providers().items() if not ok]
    if missing:
        print(
            "\nNOTE: providers without a key -> " + ", ".join(missing)
            + ".\n      Their results will be UNKNOWN(not_configured) and are never treated as safe."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
