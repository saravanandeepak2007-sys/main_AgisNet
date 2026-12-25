"""Shared fixtures for the Step 7 tests. FAKE transport only: nothing here can reach a real provider."""
import json
import ipaddress
import socket
import threading
import time
import urllib.parse

from agisnet.api.app import create_app
from agisnet.api.auth import issue_token
from agisnet.core.settings import Settings
from agisnet.orchestrator import AnalysisService
from agisnet.providers import HttpResponse, TransportError, TransportTimeout

SECRET = "k3y-" + "a1b2c3d4" * 5                      # 44 chars, synthetic
KEYS = {"web_risk_api_key": "WRKEY-secret-aaaa1111", "virustotal_api_key": "VTKEY-secret-bbbb2222",
        "urlhaus_auth_key": "UHKEY-secret-cccc3333", "urlscan_api_key": "USKEY-secret-dddd4444"}
HOSTS = {"webrisk.googleapis.com": "web_risk", "www.virustotal.com": "virustotal", "urlhaus-api.abuse.ch": "urlhaus", "urlscan.io": "urlscan"}

# canaries: none of these may ever appear in a response, log line or provider request (except where a rule says otherwise)
CANARY_OTP, CANARY_PHONE, CANARY_ACCT, CANARY_TOKEN = "482913", "9812345678", "98765432101234", "Zq8Wk2Lp9XmN4vB7cR1tY6uE3oA5sD0f"
CANARY_HOST = "sbi-kyc-update.top"
CANARY_MESSAGE = (f"Dear customer your SBI A/c {CANARY_ACCT} will be blocked. Share OTP {CANARY_OTP} or call {CANARY_PHONE} now. "
                  f"Update KYC at http://{CANARY_HOST}/x?token={CANARY_TOKEN}&otp={CANARY_OTP}")


def make_settings(**kw) -> Settings:
    base = {"app_token_secret": SECRET, "web_risk_enabled": True, "virustotal_enabled": True,
            "urlhaus_enabled": True, "urlscan_enabled": True, **KEYS}
    base.update(kw)
    return Settings(_env_file=None, **{k: v for k, v in base.items() if v is not None})


def clean_vt():
    return HttpResponse(200, {}, json.dumps({"data": {"attributes": {"last_analysis_stats": {
        "malicious": 0, "suspicious": 0, "harmless": 60, "undetected": 10, "timeout": 0}}}}).encode())


def vt_flagged(n=10):
    return HttpResponse(200, {}, json.dumps({"data": {"attributes": {"last_analysis_stats": {
        "malicious": n, "suspicious": 0, "harmless": 50, "undetected": 10, "timeout": 0}}}}).encode())


DEFAULTS = {
    "web_risk": lambda: HttpResponse(200, {}, b"{}"),
    "virustotal": lambda: HttpResponse(404, {}, b"{}"),
    "urlhaus": lambda: HttpResponse(200, {}, b'{"query_status":"no_results"}'),
    "urlscan": lambda: HttpResponse(200, {}, b"{}"),
}
WEB_RISK_LISTED = HttpResponse(200, {}, b'{"threat":{"threatTypes":["SOCIAL_ENGINEERING"],"expireTime":"x"}}')
URLHAUS_LISTED = HttpResponse(200, {}, b'{"query_status":"ok","url_status":"online","threat":"malware_download"}')


class RoutedTransport:
    """Routes by provider host. ``script[name]`` may be a response, an exception, or a callable returning either."""

    def __init__(self, **script):
        self.script, self.requests, self._lock = dict(script), [], threading.Lock()

    def set(self, name, value):
        self.script[name] = value

    def send(self, request):
        name = HOSTS[urllib.parse.urlsplit(request.url).hostname]
        with self._lock:
            self.requests.append(request)
        item = self.script.get(name) or DEFAULTS[name]
        if callable(item) and not isinstance(item, HttpResponse):
            item = item()
        if isinstance(item, Exception):
            raise item
        return item

    def hosts(self):
        return [urllib.parse.urlsplit(r.url).hostname for r in self.requests]


def make_service(settings=None, transport=None, **overrides):
    s = settings or make_settings()
    t = transport or RoutedTransport()
    return AnalysisService.from_settings(s, t, **overrides), t


def make_app(settings=None, transport=None, service=None, **kw):
    s = settings or make_settings()
    t = transport or RoutedTransport()
    svc = service or AnalysisService.from_settings(s, t)
    return create_app(s, service=svc, **kw), t, s


def token(secret=SECRET, ttl=3600, install_id=None, now=None):
    return issue_token(secret, ttl_seconds=ttl, install_id=install_id, now=now)[0]


def bearer(tok=None):
    return {"Authorization": "Bearer " + (tok or token())}


def block_network(monkeypatch):
    """Block outbound networking while permitting loopback sockets used by Windows socketpair."""
    def boom(*a, **k):
        raise AssertionError("network access attempted in a unit test")

    connect = socket.socket.connect
    connect_ex = socket.socket.connect_ex

    def loopback_only(sock, address, original):
        host = address[0] if isinstance(address, tuple) and address else None
        try:
            is_loopback = ipaddress.ip_address(host).is_loopback
        except (TypeError, ValueError):
            is_loopback = False
        if not is_loopback:
            return boom(sock, address)
        return original(sock, address)

    monkeypatch.setattr(socket.socket, "connect", lambda sock, address: loopback_only(sock, address, connect))
    monkeypatch.setattr(socket.socket, "connect_ex", lambda sock, address: loopback_only(sock, address, connect_ex))
    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(socket, "getaddrinfo", boom)
