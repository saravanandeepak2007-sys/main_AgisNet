"""The ONLY module in the backend that may talk to the network (stdlib urllib, HTTPS only, no redirects).

Everything else depends on the small ``Transport`` protocol, so tests inject a fake and never open a socket.
Safety rules enforced here: HTTPS only; host must be on an allow-list; redirects are never followed; response size
is capped; errors carry NO url/query/header text (those can contain API keys or the URL being checked).
"""
from __future__ import annotations

import http.client
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, Mapping, Optional, Protocol

DEFAULT_ALLOWED_HOSTS: FrozenSet[str] = frozenset({
    "webrisk.googleapis.com", "safebrowsing.googleapis.com", "generativelanguage.googleapis.com",
    "www.virustotal.com", "urlhaus-api.abuse.ch", "urlscan.io",
    "accounts.google.com", "oauth2.googleapis.com", "gmail.googleapis.com",
})


class TransportError(Exception):
    """Network-level failure. Message is a fixed code, never request data."""


class TransportTimeout(TransportError):
    pass


@dataclass(frozen=True)
class HttpRequest:
    method: str
    url: str = field(repr=False)
    headers: Mapping[str, str] = field(repr=False, default_factory=dict)
    body: Optional[bytes] = field(repr=False, default=None)
    timeout: float = 4.0
    max_response_bytes: Optional[int] = None

    def __repr__(self) -> str:  # never print url/query/headers (API keys, URLs under check)
        host = urllib.parse.urlsplit(self.url).hostname
        return f"HttpRequest({self.method} host={host!r} timeout={self.timeout})"


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: Mapping[str, str] = field(repr=False, default_factory=dict)
    body: bytes = field(repr=False, default=b"")

    def header(self, name: str) -> Optional[str]:
        low = name.lower()
        for k, v in self.headers.items():
            if k.lower() == low:
                return v
        return None


class Transport(Protocol):
    def send(self, request: HttpRequest) -> HttpResponse:  # pragma: no cover - interface only
        ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # type: ignore[override]
        return None  # surfaces the 3xx as an HTTPError; we report it, we never follow it


class UrllibTransport:
    """Real transport. Construct freely; it opens nothing until ``send`` is called (never done in the unit tests)."""

    def __init__(self, allowed_hosts: FrozenSet[str] = DEFAULT_ALLOWED_HOSTS, max_response_bytes: int = 1_000_000,
                 user_agent: str = "AgisNet/0.5 (+threat-intel lookup)") -> None:
        self.allowed_hosts, self.max_response_bytes, self.user_agent = allowed_hosts, max_response_bytes, user_agent

    def send(self, request: HttpRequest) -> HttpResponse:
        response_limit = request.max_response_bytes
        if response_limit is None:
            response_limit = self.max_response_bytes
        if not isinstance(response_limit, int) or isinstance(response_limit, bool) or response_limit < 1:
            raise TransportError("invalid_response_limit")
        response_limit = min(response_limit, self.max_response_bytes)
        try:
            parts = urllib.parse.urlsplit(request.url)
            hostname = parts.hostname or ""
            port = parts.port
            has_userinfo = parts.username is not None or parts.password is not None
        except (ValueError, http.client.InvalidURL, UnicodeError):
            raise TransportError("blocked_destination") from None
        if (parts.scheme != "https" or hostname not in self.allowed_hosts
                or has_userinfo or port not in (None, 443)):
            raise TransportError("blocked_destination")
        headers: Dict[str, str] = {"User-Agent": self.user_agent, **dict(request.headers)}
        req = urllib.request.Request(request.url, data=request.body, headers=headers, method=request.method)
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(), _NoRedirect())  # default context: verifies TLS
        try:
            with opener.open(req, timeout=request.timeout) as resp:
                return self._read(resp.status, resp.headers, resp, response_limit)
        except urllib.error.HTTPError as exc:  # an HTTP status, not a network failure
            try:
                return self._read(exc.code, exc.headers, exc, response_limit)
            finally:
                exc.close()
        except (http.client.InvalidURL, UnicodeError, ValueError):
            # urllib can raise parsing/validation errors that may include the URL; never propagate URL-bearing messages.
            raise TransportError("blocked_destination") from None
        except TimeoutError:
            raise TransportTimeout("timeout") from None
        except urllib.error.URLError as exc:
            if isinstance(getattr(exc, "reason", None), TimeoutError):
                raise TransportTimeout("timeout") from None
            raise TransportError("connection_error") from None
        except OSError:
            raise TransportError("connection_error") from None

    def _read(self, status: int, headers, stream, response_limit: int) -> HttpResponse:
        body = stream.read(response_limit + 1)
        if len(body) > response_limit:
            raise TransportError("response_too_large")
        return HttpResponse(status=int(status), headers={k: v for k, v in headers.items()}, body=body)
