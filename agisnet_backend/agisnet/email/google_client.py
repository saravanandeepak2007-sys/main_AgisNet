"""Bounded HTTPS OAuth and Gmail API client. Request and response secrets are never represented or logged."""
from __future__ import annotations

import base64
import json
import re
import time
import urllib.parse
from dataclasses import dataclass, field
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
MIME_PREFLIGHT_RESPONSE_BYTES = 128_000
MIME_TEXT_RESPONSE_BYTES = 512_000
MAX_EMAIL_TEXT_BYTES = 100_000
MAX_MIME_DEPTH = 12
MAX_MIME_PARTS = 128


class GmailApiError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        super().__init__(code)
        self.status_code, self.code = status_code, code


class HttpTransport(Protocol):
    def request(self, method: str, url: str, *, headers: Mapping[str, str] = (),
                json_body: Optional[bytes] = None,
                form: Optional[Mapping[str, str]] = None, timeout: float = 10.0,
                max_response_bytes: Optional[int] = None) -> tuple[int, Mapping[str, str], bytes]: ...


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
                json_body: Optional[bytes] = None,
                form: Optional[Mapping[str, str]] = None, timeout: float = 10.0,
                max_response_bytes: Optional[int] = None) -> tuple[int, Mapping[str, str], bytes]:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS or parsed.port not in (None, 443):
            raise GmailApiError(502, "google_destination_rejected")
        outgoing = {"Accept": "application/json", "User-Agent": "AgisNet/0.5", **dict(headers)}
        if form is not None and json_body is not None:
            raise ValueError("Ambiguous Google request body")
        body = urllib.parse.urlencode(form).encode("ascii") if form is not None else json_body
        if form is not None:
            outgoing["Content-Type"] = "application/x-www-form-urlencoded"
        try:
            response = self.transport.send(HttpRequest(
                method, url, outgoing, body, timeout, max_response_bytes=max_response_bytes,
            ))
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
                if result.get("error") == "invalid_grant":
                    raise GmailApiError(401, "google_reauth_required")
                raise GmailApiError(status, "google_oauth_rejected")
            if (status != 200 or not isinstance(result.get("access_token"), str)
                    or not result["access_token"].strip()
                    or any(ch.isspace() for ch in result["access_token"])
                    or ("expires_in" in result and (type(result["expires_in"]) is not int or result["expires_in"] <= 0))
                    or ("token_type" in result and str(result["token_type"]).lower() != "bearer")):
                raise GmailApiError(502, "google_invalid_token_response")
            if form.get("grant_type") == "refresh_token" and "scope" in result:
                scope = result["scope"]
                if not isinstance(scope, str) or GMAIL_SCOPE not in scope.split():
                    raise GmailApiError(401, "google_reauth_required")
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
        messages = result.get("messages", [])
        if not isinstance(messages, list) or len(messages) > min(100, limit):
            raise GmailApiError(502, "gmail_invalid_message_page")
        for row in messages:
            if not isinstance(row, dict) or not _valid_message_id(row.get("id")):
                raise GmailApiError(502, "gmail_invalid_message_page")
            ids.append(row["id"])
        next_token = result.get("nextPageToken")
        if next_token is not None and (not isinstance(next_token, str) or not next_token.strip()
                                       or len(next_token) > 2048 or next_token == page_token):
            raise GmailApiError(502, "gmail_invalid_page_token")
        return ids[:limit], next_token

    def history(self, access_token: str, cursor: str, limit: int,
                page_token: Optional[str] = None) -> tuple[list[str], Optional[str], Optional[str]]:
        query = {"startHistoryId": cursor, "historyTypes": "messageAdded", "labelId": "INBOX",
                 "fields": "history(messagesAdded(message(id))),historyId,nextPageToken",
                 "maxResults": str(min(100, limit))}
        if page_token:
            query["pageToken"] = page_token
        result = self._get(access_token, "/users/me/history", query=query)
        ids: list[str] = []
        history = result.get("history", [])
        latest_cursor = result.get("historyId")
        if (not isinstance(history, list) or not isinstance(latest_cursor, str)
                or not re.fullmatch(r"[1-9][0-9]{0,19}", latest_cursor)
                or not re.fullmatch(r"[1-9][0-9]{0,19}", cursor) or int(latest_cursor) < int(cursor)):
            raise GmailApiError(502, "gmail_invalid_history")
        for item in history:
            if not isinstance(item, dict) or not isinstance(item.get("messagesAdded"), list):
                raise GmailApiError(502, "gmail_invalid_history")
            for added in item["messagesAdded"]:
                message = added.get("message") if isinstance(added, dict) else None
                if not isinstance(message, dict) or not _valid_message_id(message.get("id")):
                    raise GmailApiError(502, "gmail_invalid_history")
                ids.append(message["id"])
        next_page = result.get("nextPageToken")
        if next_page is not None and (not isinstance(next_page, str) or not next_page.strip()
                                      or len(next_page) > 2048 or next_page == page_token):
            raise GmailApiError(502, "gmail_invalid_page_token")
        unique_ids = list(dict.fromkeys(ids))
        return unique_ids, latest_cursor, next_page

    def message_metadata(self, access_token: str, message_id: str) -> dict[str, Any]:
        message = self._message_get(access_token, message_id, {
            "format": "metadata",
            "metadataHeaders": ["From", "Subject", "Date"],
            "fields": "id,internalDate,payload(headers(name,value))",
        }, max_response_bytes=MIME_PREFLIGHT_RESPONSE_BYTES)
        if not _valid_envelope(message, message_id, metadata_only=True) or message["payload"].keys() - {"headers"}:
            raise GmailApiError(502, "google_invalid_response")
        headers, valid = _headers_by_name(message["payload"])
        if not valid or headers.keys() - {"from", "subject", "date"}:
            raise GmailApiError(502, "google_invalid_response")
        return message

    def message_text(self, access_token: str, message_id: str, *,
                     check_consent: Optional[Callable[[], None]] = None) -> tuple[dict[str, Any], str]:
        """Preflight MIME structure without body data, then request data only for safe text-only trees."""
        metadata = self._message_get(access_token, message_id, {
            "format": "full",
            "fields": _message_fields(),
        }, max_response_bytes=MIME_PREFLIGHT_RESPONSE_BYTES, check_consent=check_consent)
        if not _valid_envelope(metadata, message_id):
            return {}, "mime_malformed"
        preflight_status, _ = _inspect_mime_structure(metadata)
        if preflight_status != "ready":
            # Never pass a rejected preflight (possibly containing unsolicited data) to extraction.
            return {}, preflight_status

        depths = _leaf_depths(metadata["payload"])
        if len(depths) != 1:
            # A selector is shared across the entire array, including nested sibling arrays.
            return metadata, "mime_unsupported"

        message = self._message_get(access_token, message_id, {
            "format": "full",
            "fields": _message_fields(leaf_depth=depths.pop()),
        }, max_response_bytes=MIME_TEXT_RESPONSE_BYTES, check_consent=check_consent)
        if not _valid_envelope(message, message_id):
            return metadata, "mime_malformed"
        content_status, _ = _inspect_mime_structure(message, require_data=True)
        if content_status != "ready":
            return metadata, content_status
        if _mime_skeleton(message) != _mime_skeleton(metadata):
            return metadata, "mime_malformed"
        return message, "ready"

    def _message_get(self, access_token: str, message_id: str, query: Mapping[str, Any], *,
                     max_response_bytes: int, check_consent: Optional[Callable[[], None]] = None) -> dict[str, Any]:
        if not _valid_message_id(message_id):
            raise GmailApiError(502, "gmail_invalid_message_id")
        url = f"{GMAIL_API}/users/me/messages/{urllib.parse.quote(message_id, safe='')}?" + urllib.parse.urlencode(
            query, doseq=True,
        )
        return self._request_json("GET", url, access_token, max_response_bytes=max_response_bytes,
                                  check_consent=check_consent)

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
            }, json_body=body, timeout=10.0)
            if status == 429 or status >= 500:
                if attempt < 2:
                    time.sleep(_retry_after(headers, attempt))
                    continue
            result = _json_object(response)
            if not 200 <= status < 300:
                code = _gmail_api_error_code(status, result, history=False)
                raise GmailApiError(status, code)
            if status != 200:
                raise GmailApiError(502, "google_invalid_response")
            return result
        raise GmailApiError(502, "google_unavailable")

    def _request_json(self, method: str, url: str, token: str, *,
                      max_response_bytes: Optional[int] = None,
                      check_consent: Optional[Callable[[], None]] = None) -> dict[str, Any]:
        for attempt in range(3):
            kwargs = {"headers": {"Authorization": f"Bearer {token}"}}
            if max_response_bytes is not None:
                kwargs["max_response_bytes"] = max_response_bytes
            if check_consent is not None:
                check_consent()
            status, headers, body = self.transport.request(method, url, **kwargs)
            if status == 429 or status >= 500:
                if attempt < 2:
                    time.sleep(_retry_after(headers, attempt))
                    continue
            result = _json_object(body)
            if not 200 <= status < 300:
                code = _gmail_api_error_code(status, result, history="/history?" in url)
                raise GmailApiError(status, code)
            if status != 200:
                # A partial HTTP entity cannot establish a complete MIME tree.
                raise GmailApiError(502, "google_invalid_response")
            return result
        raise GmailApiError(502, "google_unavailable")


def _valid_message_id(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value) is not None


def _gmail_api_error_code(status: int, result: Mapping[str, Any], *, history: bool) -> str:
    """Map only stable Google error identifiers; never expose provider message text."""
    if status == 401:
        return "google_reauth_required"
    if status == 403:
        error = result.get("error")
        reasons = []
        if isinstance(error, dict):
            entries = error.get("errors")
            if isinstance(entries, list):
                reasons = [item.get("reason") for item in entries if isinstance(item, dict)]
        if any(reason in {"insufficientPermissions", "insufficient_scope"} for reason in reasons):
            return "gmail_read_scope_not_granted"
        return "gmail_api_permission_denied"
    if status == 404 and history:
        return "gmail_history_expired"
    if status == 429:
        return "google_rate_limited"
    return "gmail_api_rejected"


def _retry_after(headers: Mapping[str, str], attempt: int) -> float:
    value = next((v for k, v in headers.items() if k.lower() == "retry-after"), "")
    try:
        return min(5.0, max(0.1, float(value)))
    except (TypeError, ValueError):
        return 0.25 * (2 ** attempt)


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON field")
    return result


def _json_object(body: bytes) -> dict[str, Any]:
    try:
        value = json.loads(body.decode("utf-8"), object_pairs_hook=_unique_object)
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
        self._suppressed_depth = 0

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag.lower() in {"script", "style", "svg", "audio", "video", "object", "iframe"}:
            self._suppressed_depth += 1

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in {"script", "style", "svg", "audio", "video", "object", "iframe"}:
            self._suppressed_depth = max(0, self._suppressed_depth - 1)

    def handle_data(self, data: str) -> None:
        if self._suppressed_depth == 0:
            self.parts.append(data)


def _valid_envelope(message: dict[str, Any], message_id: str, *, metadata_only: bool = False) -> bool:
    if (message.keys() - {"id", "internalDate", "payload"} or message.get("id") != message_id
            or not isinstance(message.get("payload"), dict)):
        return False
    if metadata_only and "internalDate" not in message:
        return True
    date = message.get("internalDate")
    return (
        isinstance(date, str) and re.fullmatch(r"[0-9]{1,15}", date) is not None
        and int(date) < 253402300800000
    )


def _leaf_depths(part: Mapping[str, Any], depth: int = 0) -> set[int]:
    """Only called after validating the entire bounded preflight tree."""
    if not part.get("parts"):
        return {depth}
    return {d for child in part["parts"] for d in _leaf_depths(child, depth + 1)}


def _mime_part_fields(depth: int, *, include_data: bool) -> str:
    body_fields = "size,attachmentId,data" if include_data and depth == 0 else "size,attachmentId"
    fields = f"partId,mimeType,filename,headers(name,value),body({body_fields})"
    if depth > 0:
        fields += ",parts(" + _mime_part_fields(depth - 1, include_data=include_data) + ")"
    else:
        # Detect descendants hidden by a finite projection, without selecting their bodies.
        fields += ",parts(partId)"
    return fields


def _message_fields(*, leaf_depth: Optional[int] = None) -> str:
    depth = MAX_MIME_DEPTH if leaf_depth is None else leaf_depth
    fields = _mime_part_fields(depth, include_data=leaf_depth is not None)
    return f"id,internalDate,payload({fields})"


def _headers_by_name(part: Mapping[str, Any]) -> tuple[dict[str, list[str]], bool]:
    raw_headers = part.get("headers", [])
    if not isinstance(raw_headers, list):
        return {}, False
    found: dict[str, list[str]] = {}
    for item in raw_headers:
        if not isinstance(item, dict) or item.keys() != {"name", "value"}:
            return {}, False
        name, value = item.get("name"), item.get("value")
        if (not isinstance(name, str) or not re.fullmatch(r"[!-9;-~]{1,128}", name)
                or not isinstance(value, str) or len(value) > 8192
                or re.search(r"[\x00\r\n\ud800-\udfff]", value)):
            return {}, False
        found.setdefault(name.lower(), []).append(value)
    return found, True


def _text_charset(headers: Mapping[str, list[str]], expected_mime: str) -> Optional[str]:
    values = headers.get("content-type", [])
    if len(values) > 1:
        return None
    if not values:
        return "utf-8"
    # Allow only an optional, unambiguous charset. MIME parsers can silently
    # drop duplicate parameters or recover from a broken quoted string.
    match = re.fullmatch(
        re.escape(expected_mime) + r'(?:\s*;\s*charset\s*=\s*("?)'
        r'(utf-?8|us-ascii|ascii|iso-8859-1|windows-1252)\1)?',
        values[0].strip(), re.I | re.ASCII,
    )
    if not match:
        return None
    return (match.group(2) or "utf-8").lower()


def _mime_skeleton(message: Mapping[str, Any]) -> tuple[Any, ...]:
    """Return structure only; intentionally never includes any MIME body data."""
    def part_key(part: Mapping[str, Any]) -> tuple[Any, ...]:
        body = part["body"]
        return (
            frozenset(part), part.get("partId"), part["mimeType"], part.get("filename"),
            tuple((h["name"], h["value"]) for h in part.get("headers", [])),
            body["size"], body.get("attachmentId"),
            tuple(part_key(child) for child in part.get("parts", [])),
        )

    return message["id"], message["internalDate"], part_key(message["payload"])


def _inspect_mime_structure(message: Mapping[str, Any], *, require_data: bool = False) -> tuple[str, int]:
    """Allow only unadorned text leaves and safe multipart containers; reject uncertainty."""
    payload = message.get("payload")
    if not isinstance(payload, dict):
        return "mime_malformed", 0
    total_text_size = 0
    actual_text_size = 0
    utf8_size = 0
    part_count = 0
    part_ids: set[str] = set()

    def inspect(part: Mapping[str, Any], depth: int) -> Optional[str]:
        nonlocal total_text_size, actual_text_size, utf8_size, part_count
        part_count += 1
        if part_count > MAX_MIME_PARTS:
            return "mime_unsupported"
        if depth > MAX_MIME_DEPTH:
            return "mime_unsupported"

        if part.keys() - {"partId", "mimeType", "filename", "headers", "body", "parts"}:
            return "mime_malformed"
        part_id = part.get("partId", "")
        if (not isinstance(part_id, str) or len(part_id) > 256 or (depth and not part_id)
                or (part_id and not re.fullmatch(r"[!-~]+", part_id)) or part_id in part_ids):
            return "mime_malformed"
        part_ids.add(part_id)
        mime_value = part.get("mimeType")
        filename = part.get("filename", "")
        if not isinstance(mime_value, str) or not isinstance(filename, str):
            return "mime_malformed"
        mime = mime_value.lower()
        if not mime or filename:
            return "mime_unsupported"

        headers, headers_valid = _headers_by_name(part)
        if not headers_valid:
            return "mime_malformed"
        dispositions = headers.get("content-disposition", [])
        if len(dispositions) > 1 or any(value.strip().lower() != "inline" for value in dispositions):
            return "mime_unsupported"
        types = headers.get("content-type", [])
        if len(types) > 1 or (types and types[0].split(";", 1)[0].strip().lower() != mime):
            return "mime_malformed"
        if types and re.search(r";\s*(?:file)?name\s*[*=]", types[0], re.I):
            return "mime_unsupported"
        if headers.get("content-id"):
            # Related resources are never requested, even if they lack filenames or look textual.
            return "mime_unsupported"

        raw_body = part.get("body")
        if not isinstance(raw_body, dict) or raw_body.keys() - {"size", "attachmentId", "data"}:
            return "mime_malformed"
        size = raw_body.get("size")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            return "mime_malformed"
        if "attachmentId" in raw_body:
            attachment_id = raw_body["attachmentId"]
            if not isinstance(attachment_id, str) or not attachment_id.strip():
                return "mime_malformed"
            return "mime_unsupported"
        if not require_data and "data" in raw_body:
            # The preflight projection is not allowed to return body data.
            return "mime_malformed"

        raw_children = part.get("parts", [])
        if not isinstance(raw_children, list) or any(not isinstance(child, dict) for child in raw_children):
            return "mime_malformed"
        children = raw_children

        if mime.startswith("multipart/"):
            subtype = mime.partition("/")[2]
            if subtype not in {"alternative", "related"}:
                return "mime_unsupported"
            if depth >= MAX_MIME_DEPTH:
                return "mime_unsupported"
            if size != 0 or children == []:
                return "mime_malformed"
            if "data" in raw_body:
                return "mime_malformed"
            if subtype == "related" and len(children) != 1:
                # Multiple children can contain inline resources. Since Gmail's fields selector
                # applies to every array element, do not request any child body data.
                return "mime_unsupported"
            if subtype == "alternative" and not 1 <= len(children) <= 8:
                return "mime_unsupported"
            for child in children:
                outcome = inspect(child, depth + 1)
                if outcome is not None:
                    return outcome
            return None

        if mime not in {"text/plain", "text/html"}:
            # Filename absence is not a safety signal; unknown, image, audio, video and binary
            # MIME types are all rejected before requesting any body data.
            return "mime_unsupported"
        if children:
            return "mime_unsupported"
        charset = _text_charset(headers, mime)
        if charset is None:
            return "mime_malformed"
        if size > MAX_EMAIL_TEXT_BYTES:
            return "content_too_large"
        total_text_size += size
        if total_text_size > MAX_EMAIL_TEXT_BYTES:
            return "content_too_large"

        if require_data:
            data = raw_body.get("data")
            if "data" not in raw_body and size == 0:
                return None
            if not isinstance(data, str):
                return "mime_malformed"
            if len(data) > 4 * ((MAX_EMAIL_TEXT_BYTES + 2) // 3) + 4:
                return "content_too_large"
            decoded_text = _decode_text_data(data, charset)
            if decoded_text is None:
                return "mime_malformed"
            actual_text_size += decoded_text[1]
            utf8_size += decoded_text[2]
            if actual_text_size > MAX_EMAIL_TEXT_BYTES or utf8_size > MAX_EMAIL_TEXT_BYTES:
                return "content_too_large"
            if decoded_text[1] != size:
                return "mime_malformed"
        return None

    status = inspect(payload, 0)
    return status or "ready", total_text_size


def _decode_text_data(data: str, charset: str = "utf-8") -> Optional[tuple[str, int, int]]:
    if len(data) > 4 * ((MAX_EMAIL_TEXT_BYTES + 2) // 3) + 4:
        return None
    try:
        encoded = data.encode("ascii")
        decoded = base64.b64decode(encoded + b"=" * (-len(encoded) % 4), altchars=b"-_", validate=True)
        canonical = base64.urlsafe_b64encode(decoded)
        if encoded not in (canonical, canonical.rstrip(b"=")):
            return None
        text = decoded.decode(charset, "strict")
        if any(
            (ord(char) < 32 and char not in "\t\r\n") or ord(char) == 127 or 128 <= ord(char) <= 159
            for char in text
        ):
            return None
        return text, len(decoded), len(text.encode("utf-8"))
    except (UnicodeEncodeError, ValueError, base64.binascii.Error):
        return None


def extract_message(message: dict[str, Any]) -> dict[str, Any]:
    """Extract approved text only from a MIME tree already screened by _inspect_mime_structure."""
    payload = message.get("payload") if isinstance(message.get("payload"), dict) else {}
    headers, headers_valid = _headers_by_name(payload)
    if not headers_valid:
        headers = {}
    first_header = lambda name: headers.get(name, [""])[0]
    sender = _decode_header(first_header("from"))
    subject = _decode_header(first_header("subject"))
    date = _decode_header(first_header("date"))
    text_parts: list[tuple[str, str]] = []

    if not isinstance(payload.get("mimeType"), str):
        return {
            "sender": sender[:512], "subject": subject[:998], "date": date[:128],
            "body": "", "body_truncated": False, "mime_status": "no_content",
        }

    mime_status, _ = _inspect_mime_structure(message, require_data=True)
    if mime_status != "ready":
        return {
            "sender": sender[:512], "subject": subject[:998], "date": date[:128],
            "body": "", "body_truncated": False, "mime_status": mime_status,
        }

    def visit(part: dict[str, Any]) -> None:
        mime = part["mimeType"].split(";", 1)[0].strip().lower()
        body_part = part.get("body", {})
        data = body_part.get("data") if isinstance(body_part, dict) else None
        if mime in {"text/plain", "text/html"} and isinstance(data, str):
            part_headers, _ = _headers_by_name(part)
            charset = _text_charset(part_headers, mime)
            decoded_text = _decode_text_data(data, charset or "utf-8")
            if decoded_text is None:
                return
            raw = decoded_text[0]
            if mime == "text/html":
                parser = _TextExtractor()
                parser.feed(raw)
                raw = " ".join(parser.parts)
            text_parts.append((mime, raw))
        for child in part.get("parts", []):
            visit(child)

    visit(payload)
    body = next((value for mime, value in text_parts if mime == "text/plain"), "")
    if not body:
        body = next((value for mime, value in text_parts if mime == "text/html"), "")
    if len(body.encode("utf-8")) > MAX_EMAIL_TEXT_BYTES:
        body, mime_status = "", "content_too_large"
    return {
        "sender": sender[:512],
        "subject": subject[:998],
        "date": date[:128],
        "body": body,
        "body_truncated": False,
        "mime_status": mime_status,
    }
