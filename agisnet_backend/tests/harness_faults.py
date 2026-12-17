"""Fault-injection harness (Step 8). FAKE transport only: nothing here can reach a real provider.

``FAULTS`` is the catalogue of things a provider or the network can do wrong. Each entry builds either an HttpResponse or an
exception for the transport to raise. The matrix tests apply every fault to every provider and check ONE safety property:
a failed check is never reported as clean, never carries a threat signal, and never leaks the key or the URL.
"""
import json
import threading
import urllib.parse

from agisnet.providers import HttpResponse, TransportError, TransportTimeout
from agisnet.contracts import ProviderVerdict as V

HOSTS = {"webrisk.googleapis.com": "web_risk", "www.virustotal.com": "virustotal", "urlhaus-api.abuse.ch": "urlhaus", "urlscan.io": "urlscan"}
PROVIDERS = ("web_risk", "urlhaus", "virustotal", "urlscan")
PUBLIC_URL = "http://sbi-kyc-update.top/login"            # public-looking host: passes the privacy gate (fake, never fetched)

# verdicts that mean "no answer": none of them may ever be read as safe
FAILURE_VERDICTS = frozenset({V.UNKNOWN, V.ERROR, V.TIMEOUT, V.RATE_LIMITED, V.UNAVAILABLE, V.NOT_CONFIGURED, V.SKIPPED_PRIVACY})
ANSWERED_NEGATIVE = frozenset({V.CLEAN, V.NOT_LISTED})


def _r(status, body=b"", headers=None):
    return HttpResponse(status, headers or {}, body if isinstance(body, bytes) else json.dumps(body).encode())


FAULTS = {
    "timeout": lambda: TransportTimeout("t"),
    "connection_error": lambda: TransportError("c"),
    "http_429": lambda: _r(429, b"{}"),
    "http_429_retry_after": lambda: _r(429, b"{}", {"Retry-After": "1"}),
    "http_429_retry_after_huge": lambda: _r(429, b"{}", {"Retry-After": "999999"}),
    "http_429_retry_after_junk": lambda: _r(429, b"{}", {"Retry-After": "soon"}),
    "http_500": lambda: _r(500, b"oops"),
    "http_502": lambda: _r(502, b"bad gateway"),
    "http_503": lambda: _r(503, b"unavailable"),
    "http_401": lambda: _r(401, b'{"error":"bad key"}'),
    "http_403": lambda: _r(403, b'{"error":"forbidden"}'),
    "http_400": lambda: _r(400, b'{"error":"bad request"}'),
    "redirect_302": lambda: _r(302, b"", {"Location": "https://evil.example/"}),
    "empty_body": lambda: _r(200, b""),
    "html_instead_of_json": lambda: _r(200, b"<html>captive portal</html>"),
    "truncated_json": lambda: _r(200, b'{"threat":{"threatTypes":["SOC'),
    "json_array": lambda: _r(200, b"[]"),
    "json_null": lambda: _r(200, b"null"),
    "json_string": lambda: _r(200, b'"ok"'),
    "unexpected_schema": lambda: _r(200, b'{"unexpected":true}'),
    "wrong_types": lambda: _r(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": "many", "harmless": None}}},
                                    "query_status": 5, "threat": {"threatTypes": "SOCIAL_ENGINEERING"}}),
    "deeply_nested": lambda: _r(200, b"[" * 5000 + b"]" * 5000),
    "bad_utf8": lambda: _r(200, b"\xff\xfe\x00{"),
    "huge_numbers": lambda: _r(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 10**30, "harmless": -5}}}}),
    "http_429_retry_after_nan": lambda: _r(429, b"{}", {"Retry-After": "nan"}),
    "http_429_retry_after_negative": lambda: _r(429, b"{}", {"Retry-After": "-5"}),
    "unknown_status_418": lambda: _r(418, b"teapot"),
}


class FaultTransport:
    """Routes by provider host. ``plan[name]`` is a fault name, a response/exception, a callable, or a list consumed in order
    (the last item repeats). Records every request so tests can assert that a request was or was not made."""

    def __init__(self, plan=None, default=None):
        self.plan, self.default, self.requests, self._lock, self._pos = dict(plan or {}), default, [], threading.Lock(), {}

    def count(self, name=None):
        return sum(1 for r in self.requests if name is None or HOSTS[urllib.parse.urlsplit(r.url).hostname] == name)

    def _resolve(self, item):
        if isinstance(item, str):
            item = FAULTS[item]
        if callable(item) and not isinstance(item, HttpResponse):
            item = item()
        return item

    def send(self, request):
        name = HOSTS[urllib.parse.urlsplit(request.url).hostname]
        with self._lock:
            self.requests.append(request)
            item = self.plan.get(name, self.default)
            if isinstance(item, list):
                i = self._pos.get(name, 0)
                self._pos[name] = i + 1
                item = item[min(i, len(item) - 1)]
        if item is None:
            return HttpResponse(404, {}, b"{}")
        item = self._resolve(item)
        if isinstance(item, Exception):
            raise item
        return item


class FakeClock:
    """Deterministic clock + sleep: sleeping advances time, never waits."""

    def __init__(self):
        self.t, self.slept = 1000.0, []

    def now(self):
        return self.t

    def sleep(self, s):
        self.slept.append(s)
        self.t += s

    def advance(self, s):
        self.t += s
