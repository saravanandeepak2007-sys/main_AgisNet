"""Bounded HTTPS OAuth and Gmail API client. Request and response secrets are never represented or logged."""
from __future__ import annotations

import base64
import json
import time
import urllib.parse
from dataclasses import dataclass, field
from email import message_from_bytes
from email.header import decode_header, make_header
from html.parser import HTMLParser
from typing import Any, Callable, Mapping, Optional, Protocol
from ..providers.transport import HttpRequest, TransportError, TransportTimeout, UrllibTransport

GOOGLE_AUTH = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN = "https://oauth2.googleapis.com/token"
GOOGLE_REVOKE = "https://oauth2.googleapis.com/revoke"
GMAIL_API = "https://gmail.googleapis.com/gmail/v1"
GMAIL_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
ALLOWED_HOSTS = frozenset({"accounts.google.com", "oauth2.googleapis.com", "gmail.googleapis.com"})


class GmailApiError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        super().__init__(code)
        self.status_code, self.code = status_code, code


class HttpTransport(Protocol):
    def request(self, method: str, url: str, *, headers: Mapping[str, str] = (),
                form: Optional[Mapping[str, str]] = None, timeout: float = 10.0) -> tuple[int, Mapping[str, str], bytes]: ...


class GoogleHttpsTransport:
    """HTTPS-only fixed-host transport with redirect refusal and bounded response reads."""

    def __init__(self, max_response_bytes: int = 2_000_000) -> None:
        self.max_response_bytes = max_response_bytes
        self.transport = UrllibTransport(
            allowed_hosts=ALLOWED_HOSTS,
            max_response_bytes=max_response_bytes,
            user_agent="AgisNet/0.5",
        )

    def request(self, method: str, url: str, *, headers: Mapping[str, str] = (),
                form: Optional[Mapping[str, str]] = None, timeout: float = 10.0) -> tuple[int, Mapping[str, str], bytes]:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS or parsed.port not in (None, 443):
            raise GmailApiError(502, "google_destination_rejected")
        outgoing = {"Accept": "application/json", "User-Agent": "AgisNet/0.5", **dict(headers)}
        body = urllib.parse.urlencode(form).encode("ascii") if form is not None else None
        if form is not None:
            outgoing["Content-Type"] = "application/x-www-form-urlencoded"
        try:
            response = self.transport.send(HttpRequest(method, url, outgoing, body, timeout))
            return response.status, response.headers, response.body
        except TransportTimeout:
            raise GmailApiError(504, "google_timeout") from None
        except TransportError as exc:
            code = str(exc)
            if code == "response_too_large":
                raise GmailApiError(502, "google_response_too_large") from None
            raise GmailApiError(502, "google_unavailable") from None


@dataclass(frozen=True)
class GoogleOAuthConfig:
    client_id: str
    client_secret: str = field(repr=False)
    redirect_uri: str


class GoogleOAuthClient:
    def __init__(self, config: GoogleOAuthConfig, transport: HttpTransport, *, clock: Callable[[], float] = time.time) -> None:
        self.config, self.transport, self.clock = config, transport, clock

    def authorization_url(self, *, state: str, code_challenge: str) -> str:
        return GOOGLE_AUTH + "?" + urllib.parse.urlencode({
            "client_id": self.config.client_id,
            "redirect_uri": self.config.redirect_uri,
            "response_type": "code",
            "scope": GMAIL_SCOPE,
            "access_type": "offline",
            "prompt": "consent",
            "include_granted_scopes": "false",
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        })

    def exchange_code(self, code: str, verifier: str) -> dict[str, Any]:
        return self._token_request({
            "grant_type": "authorization_code", "code": code, "code_verifier": verifier,
            "redirect_uri": self.config.redirect_uri,
            "client_id": self.config.client_id, "client_secret": self.config.client_secret,
        })

    def refresh(self, refresh_token: str) -> dict[str, Any]:
        return self._token_request({
            "grant_type": "refresh_token", "refresh_token": refresh_token,
            "client_id": self.config.client_id, "client_secret": self.config.client_secret,
        })

    def revoke(self, refresh_token: str) -> None:
        status, _, _ = self.transport.request("POST", GOOGLE_REVOKE, form={"token": refresh_token})
        if status not in (200, 204):
            raise GmailApiError(status, "google_revocation_failed")

    def _token_request(self, form: Mapping[str, str]) -> dict[str, Any]:
        for attempt in range(3):
            status, headers, body = self.transport.request("POST", GOOGLE_TOKEN, form=form)
            if status == 429 or status >= 500:
                if attempt < 2:
                    time.sleep(_retry_after(headers, attempt))
                    continue
            result = _json_object(body)
            if not 200 <= status < 300:
                raise GmailApiError(status, "google_oauth_rejected")
            if not isinstance(result.get("access_token"), str):
                raise GmailApiError(502, "google_invalid_token_response")
            return result
        raise GmailApiError(502, "google_unavailable")


class GmailApiClient:
    def __init__(self, transport: HttpTransport, *, clock: Callable[[], float] = time.time) -> None:
        self.transport, self.clock = transport, clock

    def profile(self, access_token: str) -> dict[str, Any]:
        return self._get(access_token, "/users/me/profile")

    def start_watch(self, access_token: str, topic_name: str) -> dict[str, Any]:
        return self._post_json(access_token, "/users/me/watch", {
            "topicName": topic_name, "labelIds": ["INBOX"], "labelFilterBehavior": "include",
        })

    def list_inbox(self, access_token: str, limit: int, page_token: Optional[str] = None) -> tuple[list[str], Optional[str]]:
        ids: list[str] = []
        query = {"labelIds": "INBOX", "maxResults": str(min(100, limit))}
        if page_token:
            query["pageToken"] = page_token
        result = self._get(access_token, "/users/me/messages", query=query)
        ids.extend(row["id"] for row in result.get("messages", [])
                   if isinstance(row, dict) and isinstance(row.get("id"), str))
        next_token = result.get("nextPageToken")
        if next_token is not None and (not isinstance(next_token, str) or len(next_token) > 2048):
            raise GmailApiError(502, "gmail_invalid_page_token")
        return ids[:limit], next_token

    def history(self, access_token: str, cursor: str, limit: int,
                page_token: Optional[str] = None) -> tuple[list[str], Optional[str], Optional[str]]:
        query = {"startHistoryId": cursor, "historyTypes": "messageAdded", "maxResults": str(min(100, limit))}
        if page_token:
            query["pageToken"] = page_token
        result = self._get(access_token, "/users/me/history", query=query)
        ids: list[str] = []
        for item in result.get("history", []):
            if isinstance(item, dict):
                for added in item.get("messagesAdded", []):
                    message = added.get("message") if isinstance(added, dict) else None
                    if isinstance(message, dict) and isinstance(message.get("id"), str):
                        ids.append(message["id"])
        next_page = result.get("nextPageToken")
        if next_page is not None and (not isinstance(next_page, str) or len(next_page) > 2048):
            raise GmailApiError(502, "gmail_invalid_page_token")
        latest_cursor = result.get("historyId")
        unique_ids = list(dict.fromkeys(ids))
        if len(unique_ids) > limit:
            raise GmailApiError(503, "gmail_sync_page_limit")
        return unique_ids, latest_cursor if isinstance(latest_cursor, str) else None, next_page

    def message(self, access_token: str, message_id: str, *, full: bool) -> dict[str, Any]:
        fmt = "full" if full else "metadata"
        url = f"{GMAIL_API}/users/me/messages/{urllib.parse.quote(message_id, safe='')}?" + urllib.parse.urlencode({
            "format": fmt,
            **({"metadataHeaders": ["From", "Subject", "Date"]} if not full else {}),
        }, doseq=True)
        return self._request_json("GET", url, access_token)

    def _get(self, token: str, path: str, *, query: Optional[Mapping[str, str]] = None) -> dict[str, Any]:
        url = GMAIL_API + path
        if query:
            url += "?" + urllib.parse.urlencode(query)
        return self._request_json("GET", url, token)

    def _post_json(self, token: str, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        url = GMAIL_API + path
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        for attempt in range(3):
            status, headers, response = self.transport.request("POST", url, headers={
                "Authorization": f"Bearer {token}", "Content-Type": "application/json",
            }, timeout=10.0)
            if status == 429 or status >= 500:
                if attempt < 2:
                    time.sleep(_retry_after(headers, attempt))
                    continue
            result = _json_object(response)
            if not 200 <= status < 300:
                code = "google_rate_limited" if status == 429 else "gmail_api_rejected"
                raise GmailApiError(status, code)
            return result
        raise GmailApiError(502, "google_unavailable")

    def _request_json(self, method: str, url: str, token: str) -> dict[str, Any]:
        for attempt in range(3):
            status, headers, body = self.transport.request(method, url, headers={"Authorization": f"Bearer {token}"})
            if status == 429 or status >= 500:
                if attempt < 2:
                    time.sleep(_retry_after(headers, attempt))
                    continue
            result = _json_object(body)
            if not 200 <= status < 300:
                code = "gmail_history_expired" if status == 404 and "/history?" in url else (
                    "google_rate_limited" if status == 429 else "gmail_api_rejected"
                )
                raise GmailApiError(status, code)
            return result
        raise GmailApiError(502, "google_unavailable")


def _retry_after(headers: Mapping[str, str], attempt: int) -> float:
    value = next((v for k, v in headers.items() if k.lower() == "retry-after"), "")
    try:
        return min(5.0, max(0.1, float(value)))
    except (TypeError, ValueError):
        return 0.25 * (2 ** attempt)


def _json_object(body: bytes) -> dict[str, Any]:
    try:
        value = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise GmailApiError(502, "google_invalid_response") from None
    if not isinstance(value, dict):
        raise GmailApiError(502, "google_invalid_response")
    return value


def _decode_header(value: str) -> str:
    try:
        return str(make_header(decode_header(value)))[:1000]
    except (ValueError, LookupError):
        return value[:1000]


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []

    def handle_data(self, data: str) -> None:
        self.parts.append(data)


def extract_message(message: dict[str, Any]) -> dict[str, Any]:
    """Extract headers and text body only. Attachment parts are deliberately skipped."""
    payload = message.get("payload") if isinstance(message.get("payload"), dict) else {}
    headers = {}
    for item in payload.get("headers", []):
        if isinstance(item, dict) and isinstance(item.get("name"), str) and isinstance(item.get("value"), str):
            key = item["name"].lower()
            if key in {"from", "subject", "date"}:
                headers[key] = _decode_header(item["value"])
    text_parts: list[tuple[str, str]] = []

    def visit(part: dict[str, Any]) -> None:
        if part.get("filename"):
            return
        mime = part.get("mimeType") if isinstance(part.get("mimeType"), str) else ""
        data = (part.get("body") or {}).get("data") if isinstance(part.get("body"), dict) else None
        if mime in {"text/plain", "text/html"} and isinstance(data, str):
            try:
                raw = base64.urlsafe_b64decode(data + "=" * (-len(data) % 4)).decode("utf-8", "replace")
            except (ValueError, base64.binascii.Error):
                raw = ""
            if mime == "text/html":
                parser = _TextExtractor()
                parser.feed(raw)
                raw = " ".join(parser.parts)
            text_parts.append((mime, raw))
        for child in part.get("parts", []):
            if isinstance(child, dict):
                visit(child)

    visit(payload)
    body = next((value for mime, value in text_parts if mime == "text/plain"), "")
    if not body:
        body = next((value for mime, value in text_parts if mime == "text/html"), "")
    body_truncated = len(body) > 100_000
    return {
        "sender": headers.get("from", "")[:512],
        "subject": headers.get("subject", "")[:998],
        "date": headers.get("date", "")[:128],
        "body": body[:100_000],
        "body_truncated": body_truncated,
    }
