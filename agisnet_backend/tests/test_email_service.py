import base64
import hashlib
import json
import logging
import re
from copy import deepcopy
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from agisnet.email.crypto import EmailTokenCipher
from agisnet.email.google_client import (
    GMAIL_SCOPE,
    MAX_EMAIL_TEXT_BYTES,
    MIME_PREFLIGHT_RESPONSE_BYTES,
    MIME_TEXT_RESPONSE_BYTES,
    MAX_MIME_DEPTH,
    GmailApiClient,
    GmailApiError,
    extract_message,
)
from agisnet.email.models import Base, GmailConnection, GmailMessageRecord, GmailOAuthState, GmailWebhookEvent
from agisnet.email.service import EmailServiceConfig, EmailServiceError, GmailEmailService, parse_pubsub_push
from agisnet.core.settings import Settings
from agisnet.orchestrator import AnalysisService


def _b64(value: str) -> str:
    return base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")


class FakeGoogleTransport:
    def __init__(self):
        self.calls = []
        self.fail_revoke = False
        self.history_ids = []
        self.history_expired = False
        self.refresh_error = False
        self.rotated_refresh_token = None
        self.fail_watch = False
        self.oauth_exchange_error = False
        self.redirect_uri_mismatch = False
        self.expected_code_challenge = None
        self.missing_scope = False
        self.profile_permission_error = False
        self.empty_inbox = False
        self.message_override = None

    def request(self, method, url, *, headers=(), form=None, json_body=None, timeout=10.0, max_response_bytes=None):
        self.calls.append((method, url, dict(headers), dict(form or {})))
        path = urlsplit(url).path
        if url.endswith("/token"):
            if form and form.get("grant_type") == "authorization_code":
                if self.oauth_exchange_error:
                    return 400, {}, b'{"error":"invalid_grant","error_description":"synthetic private detail"}'
                if self.redirect_uri_mismatch:
                    return 400, {}, b'{"error":"redirect_uri_mismatch","error_description":"synthetic private detail"}'
                if self.expected_code_challenge is not None:
                    actual = base64.urlsafe_b64encode(
                        hashlib.sha256(form.get("code_verifier", "").encode("ascii")).digest()
                    ).decode("ascii").rstrip("=")
                    if actual != self.expected_code_challenge:
                        return 400, {}, b'{"error":"invalid_grant","error_description":"synthetic PKCE mismatch"}'
                body = {"access_token": "synthetic-access", "refresh_token": "synthetic-refresh",
                        "scope": "" if self.missing_scope else GMAIL_SCOPE, "expires_in": 3600}
            else:
                if self.refresh_error:
                    return 400, {}, b'{"error":"invalid_grant","error_description":"synthetic private detail"}'
                body = {"access_token": "synthetic-access", "scope": GMAIL_SCOPE, "expires_in": 3600}
                if self.rotated_refresh_token is not None:
                    body["refresh_token"] = self.rotated_refresh_token
            return 200, {}, json.dumps(body).encode()
        if url.endswith("/revoke"):
            return (503 if self.fail_revoke else 200), {}, b"{}"
        if path.endswith("/users/me/profile"):
            if self.profile_permission_error:
                return 403, {}, b'{"error":{"errors":[{"reason":"insufficientPermissions"}]}}'
            return 200, {}, b'{"emailAddress":"synthetic@example.test","historyId":"100"}'
        if path.endswith("/users/me/watch"):
            assert json.loads(json_body)["topicName"].startswith("projects/")
            if self.fail_watch:
                return 403, {}, b'{"error":{"errors":[{"reason":"insufficientPermissions"}]}}'
            return 200, {}, b'{"historyId":"101","expiration":"4102444800000"}'
        if path.endswith("/users/me/messages") and "?" in url:
            if self.empty_inbox:
                return 200, {}, b'{"messages":[]}'
            return 200, {}, b'{"messages":[{"id":"synthetic-message-1"}]}'
        if path.endswith("/users/me/history"):
            if self.history_expired:
                return 404, {}, b'{"error":{"message":"synthetic expired cursor"}}'
            return 200, {}, b'{"historyId":"102","history":[{"messagesAdded":[{"message":{"id":"synthetic-message-1"}}]}]}'
        if path.endswith("/users/me/messages/synthetic-message-1"):
            payload = self.message_override or {"id": "synthetic-message-1", "internalDate": "1766275200000", "payload": {
                "mimeType": "multipart/alternative",
                "body": {"size": 0},
                "headers": [
                    {"name": "From", "value": "Synthetic Sender <sender@example.test>"},
                    {"name": "Subject", "value": "Synthetic email"},
                    {"name": "Date", "value": "Sun, 21 Dec 2025 00:00:00 +0000"},
                ],
                "parts": [
                    {"partId": "plain", "mimeType": "text/plain", "body": {
                        "size": len("Synthetic email asks for an OTP at https://example.test"),
                        "data": _b64("Synthetic email asks for an OTP at https://example.test"),
                    }},
                    {"partId": "html", "mimeType": "text/html", "body": {
                        "size": len("<p>Synthetic email asks for an OTP at https://example.test</p>"),
                        "data": _b64("<p>Synthetic email asks for an OTP at https://example.test</p>"),
                    }},
                ],
            }}
            query = parse_qs(urlsplit(url).query)
            return 200, {}, json.dumps(_project(payload, _parse_fields(query["fields"][0]))).encode()
        raise AssertionError(f"Unexpected mocked Google request: {method} {url}")


def _parse_fields(fields):
    """Parse the actual wire selector independently of the production mask builder."""
    tokens = re.findall(r"[A-Za-z]+|[(),]", fields)
    assert "".join(tokens) == fields
    stream = iter(tokens)

    def selection(end):
        result = {}
        while True:
            key = next(stream)
            assert key.isalpha() and key not in result
            delimiter = next(stream, None)
            if delimiter == "(":
                result[key] = selection(")")
                delimiter = next(stream, None)
            else:
                result[key] = None
            if delimiter == end:
                return result
            assert delimiter == ","

    return selection(None)


def _project(value, selector):
    if selector is None:
        return deepcopy(value)
    if isinstance(value, list):
        return [_project(child, selector) for child in value]
    if not isinstance(value, dict):
        return value  # preserve deliberately malformed fixtures
    return {k: _project(value[k], sub) for k, sub in selector.items() if k in value}


def _text_part(mime, value, *, headers=None, filename=None, encoded=None, size=None):
    data = _b64(value) if encoded is None else encoded
    body_size = len(value.encode("utf-8")) if size is None else size
    part_headers = [{"name": name, "value": header_value} for name, header_value in (headers or {}).items()]
    part = {"partId": f"part-{mime}", "mimeType": mime, "headers": part_headers,
            "body": {"size": body_size, "data": data}}
    if filename is not None:
        part["filename"] = filename
    return part


def _multipart(subtype, *parts, headers=None):
    part_headers = [{"name": name, "value": value} for name, value in (headers or {}).items()]
    return {"partId": f"container-{subtype}", "mimeType": f"multipart/{subtype}",
            "headers": part_headers, "body": {"size": 0}, "parts": list(parts)}


def _mime_message(root):
    def assign_ids(part, path):
        part["partId"] = path
        for i, child in enumerate(part.get("parts", [])):
            assign_ids(child, f"{path}.{i}")

    root = deepcopy(root)
    assign_ids(root, "0")
    root["headers"] = [
        {"name": "From", "value": "Synthetic Sender <sender@example.test>"},
        {"name": "Subject", "value": "Synthetic MIME message"},
        {"name": "Date", "value": "Mon, 22 Dec 2025 00:00:00 +0000"},
        *root.get("headers", []),
    ]
    return {"id": "synthetic-message-1", "internalDate": "1766361600000", "payload": root}


class MimeResponseTransport:
    """Mock Gmail's partial-response projection while recording each wire request and cap."""

    def __init__(self, message, inject=None):
        self.message = message
        self.inject = inject
        self.calls = []

    def request(self, method, url, *, headers=(), form=None, timeout=10.0, max_response_bytes=None):
        assert method == "GET"
        assert urlsplit(url).path == "/gmail/v1/users/me/messages/synthetic-message-1"
        query = parse_qs(urlsplit(url).query)
        assert query["format"] == ["full"]
        assert set(query) == {"format", "fields"} and len(query["fields"]) == 1
        fields = query.get("fields", [""])[0]
        include_data = "body(size,attachmentId,data)" in fields
        self.calls.append({"url": url, "fields": fields, "include_data": include_data,
                           "max_response_bytes": max_response_bytes})
        projected = _project(self.message, _parse_fields(fields))
        if self.inject:
            # Deliberately violate the upstream contract after projection. Bytes have
            # already been delivered to the client when it detects this violation.
            self.inject(len(self.calls), projected)
        return 200, {}, json.dumps(projected).encode("utf-8")


def _expected_mask(depth, *, data):
    prefix = "partId,mimeType,filename,headers(name,value),body(size,attachmentId"
    leaf = prefix + (",data" if data else "") + "),parts(partId)"
    return "id,internalDate,payload(" + (prefix + "),parts(") * depth + leaf + ")" * (depth + 1)


def test_selective_mime_retrieval_supports_text_alternatives_and_safe_nested_containers():
    messages = [
        _mime_message(_multipart(
            "alternative",
            _text_part("text/plain", "Synthetic plain body"),
            _text_part("text/html", "<p>Synthetic HTML body</p>"),
        )),
        _mime_message(_multipart(
            "related",
            _multipart(
                "alternative",
                _text_part("text/plain", "Nested plain body"),
                _text_part("text/html", "<p>Nested HTML body</p>"),
            ),
        )),
    ]

    for depth, (message, expected_body) in enumerate(zip(messages, ("Synthetic plain body", "Nested plain body")), 1):
        transport = MimeResponseTransport(message)
        retrieved, status = GmailApiClient(transport).message_text("synthetic-access", "synthetic-message-1")
        assert status == "ready"
        assert extract_message(retrieved)["body"] == expected_body
        assert len(transport.calls) == 2
        preflight, text_request = transport.calls
        assert preflight["fields"] == _expected_mask(MAX_MIME_DEPTH, data=False)
        assert text_request["fields"] == _expected_mask(depth, data=True)
        assert not preflight["include_data"]
        assert "data" not in preflight["fields"]
        assert text_request["include_data"]
        assert preflight["max_response_bytes"] == MIME_PREFLIGHT_RESPONSE_BYTES
        assert text_request["max_response_bytes"] == MIME_TEXT_RESPONSE_BYTES


@pytest.mark.parametrize("depth", [0, MAX_MIME_DEPTH])
def test_mime_leaf_projection_and_terminal_sentinel(depth):
    root = _text_part("text/plain", "text")
    for _ in range(depth):
        root = _multipart("alternative", root)
    transport = MimeResponseTransport(_mime_message(root))
    message, status = GmailApiClient(transport).message_text("synthetic", "synthetic-message-1")
    assert status == "ready" and extract_message(message)["body"] == "text"
    assert [c["fields"] for c in transport.calls] == [
        _expected_mask(MAX_MIME_DEPTH, data=False), _expected_mask(depth, data=True),
    ]


def _assert_mime_rejected(email_service, root, *, calls=1, inject=None, depth=1):
    service, sessions, _ = email_service
    owner = "M" * 22
    state = parse_qs(urlsplit(service.start_oauth(owner)).query)["state"][0]
    connection = service.complete_oauth(state=state, code="synthetic-code")
    service.set_full_content_consent(owner, connection, True)
    service.set_cloud_analysis_consent(owner, connection, True)
    service.set_external_url_analysis_consent(owner, connection, True)
    transport = MimeResponseTransport(_mime_message(root), inject)
    service.gmail = GmailApiClient(transport)

    class ForbiddenAnalysis:
        def analyze_email(self, **kwargs):
            pytest.fail("Rejected MIME reached analysis/provider pipeline")

    service.analysis_service = ForbiddenAnalysis()
    result = service.analyze_message(owner, connection, "synthetic-message-1")
    assert result["analysis_result"] is None and result["completeness"] == "metadata_only"
    assert result["analysis_status"] in {"mime_unsupported", "mime_malformed", "content_too_large"}
    with sessions() as db:
        record = db.scalar(select(GmailMessageRecord))
        assert record.analysis_result is None and record.analysis_status == result["analysis_status"]
        assert record.sender_ciphertext and record.subject_ciphertext
    expected = [_expected_mask(MAX_MIME_DEPTH, data=False)]
    if calls == 2:
        expected.append(_expected_mask(depth, data=True))
    assert [c["fields"] for c in transport.calls] == expected
    assert all("/attachments/" not in c["url"] for c in transport.calls)
    return result["analysis_status"]


@pytest.mark.parametrize("mime", [
    "image/png", "audio/mpeg", "video/mp4", "application/octet-stream", "message/rfc822",
])
def test_mime_unnamed_nontext_leaf_blocks_whole_alternative(email_service, mime):
    root = _multipart("alternative", _text_part("text/plain", "text"), _text_part(mime, "bytes"))
    assert _assert_mime_rejected(email_service, root) == "mime_unsupported"


@pytest.mark.parametrize("attachment_id", ["", " ", None, 7, False, {}, [], "stored-part"])
def test_mime_attachment_id_presence_always_blocks_request(email_service, attachment_id):
    leaf = _text_part("text/plain", "text")
    leaf["body"]["attachmentId"] = attachment_id
    _assert_mime_rejected(email_service, _multipart("related", leaf))


@pytest.mark.parametrize("case", [
    "mixed", "nested_mixed", "boundary", "named", "disposition", "extended_name",
    "charset", "missing_size", "size", "total", "container_size", "type_conflict",
])
def test_mime_unsafe_preflight_stops_before_data(email_service, case):
    leaf = _text_part("text/plain", "text")
    root = _multipart("alternative", leaf)
    if case == "mixed":
        root["parts"].append(_multipart("related", _text_part("text/html", "html")))
    elif case == "nested_mixed":
        root = _multipart("alternative", root, _multipart("related", _multipart("alternative", leaf)))
    elif case == "boundary":
        leaf["parts"] = [_text_part("image/png", "hidden")]
        for _ in range(MAX_MIME_DEPTH - 1):
            root = _multipart("alternative", root)
    elif case == "named":
        leaf["filename"] = "file.txt"
    elif case == "disposition":
        leaf["headers"] = [{"name": "Content-Disposition", "value": "attachment"}]
    elif case == "extended_name":
        leaf["headers"] = [{"name": "Content-Type", "value": "text/plain; name*0*=utf-8''file"}]
    elif case == "charset":
        leaf["headers"] = [{"name": "Content-Type", "value": "text/plain; charset=no-such-encoding"}]
    elif case == "missing_size":
        del leaf["body"]["size"]
    elif case == "size":
        leaf["body"]["size"] = MAX_EMAIL_TEXT_BYTES + 1
    elif case == "total":
        root["parts"].append(_text_part("text/html", "x", size=MAX_EMAIL_TEXT_BYTES))
    elif case == "container_size":
        root["body"]["size"] = 1
    elif case == "type_conflict":
        root["headers"] = [{"name": "Content-Type", "value": "multipart/mixed"}]
    _assert_mime_rejected(email_service, root)


@pytest.mark.parametrize("phase", [1, 2])
@pytest.mark.parametrize("case", [
    "wrong_id", "raw", "unknown_part", "unknown_body", "unknown_header", "container_data",
    "empty_container_data", "null_container_data", "bad_part_id", "null_parts", "attachment_id",
])
def test_mime_upstream_contract_violation_never_scores(email_service, phase, case):
    def inject(number, response):
        if number != phase:
            return
        root = response["payload"]
        child = root["parts"][0]
        if case == "wrong_id":
            response["id"] = "someone-else"
        elif case == "raw":
            response["raw"] = "unexpected"
        elif case == "unknown_part":
            child["extra"] = True
        elif case == "unknown_body":
            child["body"]["bytes"] = "unexpected"
        elif case == "unknown_header":
            root["headers"][0]["other"] = 1
        elif case.endswith("container_data"):
            root["body"]["data"] = {"empty_container_data": "", "null_container_data": None}.get(case, "YQ")
        elif case == "bad_part_id":
            child["partId"] = 12
        elif case == "null_parts":
            child["parts"] = None
        elif case == "attachment_id":
            child["body"]["attachmentId"] = "unexpected"

    root = _multipart("alternative", _text_part("text/plain", "text"))
    _assert_mime_rejected(email_service, root, calls=phase, inject=inject)


@pytest.mark.parametrize("case", [
    "preflight_data", "part_id", "header", "size", "date", "type", "extra_child", "duplicate_id",
    "missing_data", "malformed_base64", "noncanonical", "bad_utf8", "binary", "encoded", "decoded",
])
def test_mime_changed_skeleton_and_invalid_text_never_score(email_service, case):
    def inject(number, response):
        root = response["payload"]
        leaf = root["parts"][0]
        if case == "preflight_data":
            leaf["body"]["data"] = _b64("text")
        elif number == 2:
            if case == "part_id":
                leaf["partId"] = "other"
            elif case == "header":
                root["headers"][0]["value"] = "changed"
            elif case == "size":
                leaf["body"] = {"size": 1, "data": _b64("x")}
            elif case == "date":
                response["internalDate"] = "1766361600001"
            elif case == "type":
                leaf["mimeType"] = "text/html"
            elif case == "extra_child":
                root["parts"].append(_text_part("text/html", "new"))
            elif case == "duplicate_id":
                root["parts"].append(deepcopy(leaf))
            elif case == "missing_data":
                del leaf["body"]["data"]
            elif case == "malformed_base64":
                leaf["body"]["data"] = "%%%?"
            elif case == "noncanonical":
                leaf["body"]["data"] = "dGV4dB"
            elif case == "bad_utf8":
                leaf["body"]["data"] = base64.urlsafe_b64encode(b"\xffabc").decode()
            elif case == "binary":
                leaf["body"]["data"] = _b64("\0abc")
            elif case == "encoded":
                leaf["body"]["data"] = "a" * (2 * MAX_EMAIL_TEXT_BYTES)
            elif case == "decoded":
                leaf["body"]["data"] = _b64("x" * (MAX_EMAIL_TEXT_BYTES + 1))

    root = _multipart("alternative", _text_part("text/plain", "text"))
    status = _assert_mime_rejected(email_service, root, calls=1 if case == "preflight_data" else 2, inject=inject)
    assert status == ("content_too_large" if case in {"encoded", "decoded"} else "mime_malformed")


def test_mime_combined_utf8_size_after_charset_conversion(email_service):
    encoded = base64.urlsafe_b64encode(b"\xe9" * 30_000).decode()
    leaf = _text_part("text/plain", "", encoded=encoded, size=30_000,
                      headers={"Content-Type": "text/plain; charset=iso-8859-1"})
    root = _multipart("alternative", leaf, deepcopy(leaf))
    assert _assert_mime_rejected(email_service, root, calls=2) == "content_too_large"


def test_mime_duplicate_json_keys_rejected_before_projection():
    class DuplicateTransport:
        def request(self, method, url, **kwargs):
            assert "data" not in parse_qs(urlsplit(url).query)["fields"][0]
            return 200, {}, b'{"payload":{"body":{"data":"hidden"},"body":{"size":0}}}'

    with pytest.raises(GmailApiError, match="google_invalid_response"):
        GmailApiClient(DuplicateTransport()).message_text("synthetic", "synthetic-message-1")


@pytest.mark.parametrize("parameter", ['charset="utf-8', 'charset=utf-8; charset=ascii', 'charset='])
def test_mime_ambiguous_charset_stops_preflight(email_service, parameter):
    root = _text_part("text/plain", "text", headers={"Content-Type": "text/plain; " + parameter})
    assert _assert_mime_rejected(email_service, root) == "mime_malformed"


@pytest.mark.parametrize("phase", [1, 2])
def test_mime_http_partial_response_is_never_accepted(phase):
    class PartialTransport(MimeResponseTransport):
        def request(self, *args, **kwargs):
            status, headers, body = super().request(*args, **kwargs)
            return (206 if len(self.calls) == phase else status), headers, body

    transport = PartialTransport(_mime_message(_text_part("text/plain", "text")))
    with pytest.raises(GmailApiError, match="google_invalid_response"):
        GmailApiClient(transport).message_text("synthetic", "synthetic-message-1")
    assert len(transport.calls) == phase


@pytest.mark.parametrize("extra", [{"raw": "unexpected"}, {"id": "other"}, {"payload": {"body": {"data": "eA"}}}])
def test_mime_metadata_sync_rejects_unrequested_content(extra):
    class MetadataTransport:
        def request(self, method, url, **kwargs):
            assert parse_qs(urlsplit(url).query) == {
                "format": ["metadata"], "metadataHeaders": ["From", "Subject", "Date"],
                "fields": ["id,internalDate,payload(headers(name,value))"],
            }
            response = {"id": "synthetic-message-1", "payload": {"headers": []}, **extra}
            return 200, {}, json.dumps(response).encode()

    with pytest.raises(GmailApiError, match="google_invalid_response"):
        GmailApiClient(MetadataTransport()).message_metadata("synthetic", "synthetic-message-1")


@pytest.mark.parametrize(
    "attachment_mime,filename,disposition,container",
    [
        ("application/pdf", "invoice.pdf", "attachment", "mixed"),
        ("image/png", None, "inline", "related"),
        ("text/plain", None, "attachment", "alternative"),
        ("application/octet-stream", None, None, "alternative"),
        ("audio/mpeg", None, "inline", "related"),
        ("video/mp4", None, "inline", "related"),
    ],
)
def test_attachment_or_nontext_mime_is_rejected_before_requesting_body_data(
    attachment_mime, filename, disposition, container,
):
    attachment_headers = {}
    if disposition:
        attachment_headers["Content-Disposition"] = disposition
    if container == "related":
        attachment_headers["Content-ID"] = "<inline-resource@example.test>"
    binary = _text_part(
        attachment_mime, "SYNTHETIC BINARY SENTINEL", filename=filename,
        headers=attachment_headers,
    )
    text_body = _text_part("text/plain", "Safe text body")
    if container == "mixed":
        root = _multipart("mixed", text_body, binary)
    elif container == "related":
        root = _multipart("related", text_body, binary)
    else:
        root = _multipart("alternative", text_body, binary)

    transport = MimeResponseTransport(_mime_message(root))
    response, status = GmailApiClient(transport).message_text("synthetic-access", "synthetic-message-1")

    assert status == "mime_unsupported"
    assert len(transport.calls) == 1
    assert not transport.calls[0]["include_data"]
    assert "data" not in transport.calls[0]["fields"]
    assert extract_message(response)["body"] == ""
    assert all("/attachments/" not in call["url"] for call in transport.calls)


def test_related_message_with_inline_image_is_skipped_without_image_body_request():
    root = _multipart(
        "related",
        _text_part("text/html", "<p>Body</p>"),
        _text_part(
            "image/png", "INLINE IMAGE SENTINEL", headers={
                "Content-ID": "<logo@example.test>", "Content-Disposition": "inline",
            },
        ),
    )
    transport = MimeResponseTransport(_mime_message(root))

    message, status = GmailApiClient(transport).message_text("synthetic-access", "synthetic-message-1")

    assert status == "mime_unsupported"
    assert len(transport.calls) == 1
    assert not transport.calls[0]["include_data"]
    assert extract_message(message)["body"] == ""


def test_malformed_mime_and_base64_fail_closed():
    malformed_structure = _mime_message(_multipart("alternative", _text_part("text/plain", "body")))
    malformed_structure["payload"]["parts"] = "not-an-array"
    transport = MimeResponseTransport(malformed_structure)
    response, status = GmailApiClient(transport).message_text("synthetic-access", "synthetic-message-1")
    assert status == "mime_malformed"
    assert len(transport.calls) == 1
    assert extract_message(response)["body"] == ""

    malformed_data = _mime_message(_text_part("text/plain", "ignored", encoded="%%%not-base64%%%", size=10))
    transport = MimeResponseTransport(malformed_data)
    response, status = GmailApiClient(transport).message_text("synthetic-access", "synthetic-message-1")
    assert status == "mime_malformed"
    assert len(transport.calls) == 2
    assert extract_message(response)["body"] == ""

    binary_text_part = _mime_message({
        "partId": "binary-text", "mimeType": "text/plain", "headers": [],
        "body": {"size": 2, "data": base64.urlsafe_b64encode(b"\x00\xff").decode("ascii").rstrip("=")},
    })
    transport = MimeResponseTransport(binary_text_part)
    response, status = GmailApiClient(transport).message_text("synthetic-access", "synthetic-message-1")
    assert status == "mime_malformed"
    assert len(transport.calls) == 2
    assert extract_message(response)["body"] == ""


def test_oversized_text_is_rejected_before_or_during_bounded_body_retrieval():
    oversized_preflight = _mime_message(_text_part("text/plain", "not fetched", size=MAX_EMAIL_TEXT_BYTES + 1))
    transport = MimeResponseTransport(oversized_preflight)
    _, status = GmailApiClient(transport).message_text("synthetic-access", "synthetic-message-1")
    assert status == "content_too_large"
    assert len(transport.calls) == 1
    assert not transport.calls[0]["include_data"]

    oversized_data = _mime_message(_text_part("text/plain", "x" * (MAX_EMAIL_TEXT_BYTES + 1), size=1))
    transport = MimeResponseTransport(oversized_data)
    _, status = GmailApiClient(transport).message_text("synthetic-access", "synthetic-message-1")
    assert status == "content_too_large"
    assert len(transport.calls) == 2
    assert transport.calls[-1]["max_response_bytes"] == MIME_TEXT_RESPONSE_BYTES


def test_http_transport_enforces_per_request_response_byte_limit(monkeypatch):
    from agisnet.providers.transport import HttpRequest, TransportError, UrllibTransport

    class OversizedResponse:
        status = 200
        headers = {}

        def __init__(self):
            self.read_size = None

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, traceback):
            return False

        def read(self, size):
            self.read_size = size
            return b"x" * size

    response = OversizedResponse()

    class FakeOpener:
        def open(self, request, timeout):
            return response

    monkeypatch.setattr("agisnet.providers.transport.urllib.request.build_opener", lambda *args: FakeOpener())
    transport = UrllibTransport(max_response_bytes=1_000)

    with pytest.raises(TransportError, match="response_too_large"):
        transport.send(HttpRequest(
            "GET", "https://gmail.googleapis.com/test", max_response_bytes=23,
        ))
    assert response.read_size == 24


def test_deep_mime_tree_is_skipped_when_preflight_depth_is_exceeded():
    root = _text_part("text/plain", "deep body")
    for _ in range(MAX_MIME_DEPTH + 1):
        root = _multipart("alternative", root)
    transport = MimeResponseTransport(_mime_message(root))

    _, status = GmailApiClient(transport).message_text("synthetic-access", "synthetic-message-1")

    assert status == "mime_unsupported"
    assert len(transport.calls) == 1
    assert not transport.calls[0]["include_data"]


def test_unsafe_gmail_message_is_not_sent_to_existing_analysis_service(email_service):
    service, _, transport = email_service
    owner = "R" * 22
    connection_id = service.complete_oauth(
        state=parse_qs(urlsplit(service.start_oauth(owner)).query)["state"][0], code="synthetic-code",
    )
    service.set_full_content_consent(owner, connection_id, True)
    analysis_calls = []
    original = service.analysis_service

    class RecordingAnalysisService:
        def analyze_email(self, **kwargs):
            analysis_calls.append(kwargs)
            return original.analyze_email(**kwargs)

    service.analysis_service = RecordingAnalysisService()
    transport.message_override = _mime_message(_multipart(
        "related",
        _text_part("text/html", "<p>Safe body</p>"),
        _text_part("image/png", "ATTACHMENT SENTINEL", headers={"Content-ID": "<x>"}),
    ))

    result = service.analyze_message(owner, connection_id, "synthetic-message-1")

    assert result["analysis_status"] == "mime_unsupported"
    assert result["analysis_result"] is None
    assert analysis_calls == []
    message_calls = [call for call in transport.calls if "/users/me/messages/synthetic-message-1?" in call[1]]
    assert len(message_calls) == 2  # metadata sync plus MIME-only preflight; no body-data request
    assert all("data" not in parse_qs(urlsplit(call[1]).query).get("fields", [""])[0] for call in message_calls)


@pytest.fixture
def email_service():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    sessions = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    transport = FakeGoogleTransport()
    service = GmailEmailService(
        sessions, EmailTokenCipher(EmailTokenCipher.generate_key()),
        EmailServiceConfig("synthetic-client-id", "synthetic-client-secret", "https://agisnet.example.test/v1/email/oauth/callback",
                           "projects/test-project/topics/agisnet-test", 20, 30, body_analysis_enabled=True),
        transport=transport,
        analysis_service=AnalysisService(clients=[]),
        clock=lambda: 1_766_275_200.0,
    )
    return service, sessions, transport


def test_oauth_state_is_pkce_bound_hashed_and_one_time(email_service):
    service, sessions, transport = email_service
    authorization_url = service.start_oauth("A" * 22)
    params = parse_qs(urlsplit(authorization_url).query)
    assert params["scope"] == [GMAIL_SCOPE]
    assert params["code_challenge_method"] == ["S256"]
    assert params["access_type"] == ["offline"]
    assert "synthetic-client-secret" not in authorization_url
    state = params["state"][0]
    state_hash = __import__("hashlib").sha256(state.encode()).digest()
    with sessions() as db:
        saved = db.get(GmailOAuthState, state_hash)
        assert saved is not None
        assert state.encode() not in saved.state_hash
        assert b"synthetic" not in saved.code_verifier_ciphertext
        verifier = service.cipher.decrypt(saved.code_verifier_ciphertext, associated_data=f"gmail-oauth:{state_hash.hex()}")
    challenge = base64.urlsafe_b64encode(__import__("hashlib").sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
    assert params["code_challenge"] == [challenge]

    connection_id = service.complete_oauth(state=state, code="synthetic-code")
    exchange = next(call for call in transport.calls if call[3].get("grant_type") == "authorization_code")
    assert exchange[3]["code_verifier"] == verifier
    assert service.list_connections("A" * 22)[0]["id"] == connection_id
    assert service.list_connections("A" * 22)[0]["cloud_analysis_consent"] is False
    assert service.list_connections("A" * 22)[0]["external_url_analysis_consent"] is False
    with pytest.raises(EmailServiceError, match="state_invalid_or_expired"):
        service.complete_oauth(state=state, code="synthetic-code")
    with sessions() as db:
        row = db.get(GmailConnection, connection_id)
        assert row is not None
        assert b"synthetic-refresh" not in row.refresh_token_ciphertext
        assert b"synthetic@example.test" not in row.account_email_ciphertext
        assert row.history_cursor == "101"
        assert db.scalar(select(GmailMessageRecord)).analysis_status == "not_analyzed"


def test_expired_oauth_state_is_rejected(email_service):
    service, sessions, _ = email_service
    state = parse_qs(urlsplit(service.start_oauth("I" * 22)).query)["state"][0]
    state_hash = __import__("hashlib").sha256(state.encode()).digest()
    with sessions.begin() as db:
        saved = db.get(GmailOAuthState, state_hash)
        assert saved is not None
        saved.expires_at = datetime.fromtimestamp(1_766_275_199, timezone.utc)
    with pytest.raises(EmailServiceError, match="state_invalid_or_expired"):
        service.complete_oauth(state=state, code="synthetic-code")


def test_pkce_mismatch_is_rejected_by_the_mocked_google_exchange(email_service):
    service, sessions, transport = email_service
    owner = "K" * 22
    params = parse_qs(urlsplit(service.start_oauth(owner)).query)
    state = params["state"][0]
    state_hash = hashlib.sha256(state.encode()).digest()
    transport.expected_code_challenge = params["code_challenge"][0]
    with sessions.begin() as db:
        saved = db.get(GmailOAuthState, state_hash)
        assert saved is not None
        saved.code_verifier_ciphertext = service.cipher.encrypt(
            "deliberately-wrong-verifier", associated_data=f"gmail-oauth:{state_hash.hex()}"
        )

    with pytest.raises(GmailApiError, match="google_reauth_required"):
        service.complete_oauth(state=state, code="synthetic-code")
    assert service.list_connections(owner) == []


def test_oauth_redirect_uri_mismatch_is_rejected_by_the_mocked_google_exchange(email_service):
    service, _, transport = email_service
    owner = "L" * 22
    state = parse_qs(urlsplit(service.start_oauth(owner)).query)["state"][0]
    transport.redirect_uri_mismatch = True

    with pytest.raises(GmailApiError, match="google_oauth_rejected"):
        service.complete_oauth(state=state, code="synthetic-code")
    assert service.list_connections(owner) == []


def test_oauth_token_exchange_failure_and_missing_read_scope_are_rejected(email_service):
    service, _, transport = email_service
    owner = "O" * 22
    state = parse_qs(urlsplit(service.start_oauth(owner)).query)["state"][0]
    transport.oauth_exchange_error = True
    with pytest.raises(GmailApiError) as rejected:
        service.complete_oauth(state=state, code="synthetic-code")
    assert rejected.value.code == "google_reauth_required"
    assert "synthetic private detail" not in str(rejected.value)

    transport.oauth_exchange_error = False
    transport.missing_scope = True
    state = parse_qs(urlsplit(service.start_oauth(owner)).query)["state"][0]
    with pytest.raises(EmailServiceError, match="gmail_read_scope_not_granted"):
        service.complete_oauth(state=state, code="synthetic-code")


def test_empty_mailbox_and_missing_google_permission_are_not_reported_as_analyzed(email_service):
    service, _, transport = email_service
    owner = "P" * 22
    transport.empty_inbox = True
    connection_id = service.complete_oauth(
        state=parse_qs(urlsplit(service.start_oauth(owner)).query)["state"][0], code="synthetic-code",
    )
    assert service.list_messages(owner, connection_id) == []
    transport.profile_permission_error = True
    with pytest.raises(GmailApiError) as denied:
        service.gmail.profile("synthetic-access")
    assert denied.value.code == "gmail_read_scope_not_granted"


def test_config_rejects_unallowlisted_oauth_redirect_uri():
    from agisnet.email.service import config_from_settings

    with pytest.raises(ValueError, match="not an allowed callback"):
        config_from_settings(Settings(
            env="test",
            database_url="sqlite:///synthetic.db",
            email_token_encryption_key=EmailTokenCipher.generate_key(),
            google_oauth_client_id="synthetic-client-id",
            google_oauth_client_secret="synthetic-client-secret",
            google_oauth_redirect_uri="https://attacker.example.test/v1/email/oauth/callback",
            google_pubsub_topic="projects/synthetic/topics/test",
            google_pubsub_audience="https://agisnet.example.test/v1/email/webhooks/gmail",
            google_pubsub_service_account="agisnet@test-project.iam.gserviceaccount.com",
            email_webhook_public_url="https://agisnet.example.test/v1/email/webhooks/gmail",
        ))


@pytest.mark.parametrize("environment", ["prod", "staging"])
def test_deployed_settings_accept_render_style_postgresql_url_without_connecting(environment):
    from agisnet.email.service import config_from_settings

    settings = Settings(
        env=environment, app_token_secret="synthetic-app-token-secret-long-enough-for-tests",
        staging_backend_origin="https://agisnet.example.test", staging_google_project_id="test-project",
        google_pubsub_subscription="projects/test-project/subscriptions/test",
        staging_database_host="localhost", staging_database_name="synthetic-db",
        database_url="postgresql://synthetic-user:synthetic-password@localhost:5432/synthetic-db",
        email_token_encryption_key=EmailTokenCipher.generate_key(),
        google_oauth_client_id="synthetic-client-id",
        google_oauth_client_secret="synthetic-client-secret",
        google_oauth_redirect_uri="https://agisnet.example.test/v1/email/oauth/callback",
        google_pubsub_topic="projects/test-project/topics/test",
        google_pubsub_audience="https://agisnet.example.test/v1/email/webhooks/gmail",
        google_pubsub_service_account="agisnet@test-project.iam.gserviceaccount.com",
        email_webhook_public_url="https://agisnet.example.test/v1/email/webhooks/gmail",
    )
    config = config_from_settings(settings)
    assert config.oauth_client_id == "synthetic-client-id"
    assert config.body_analysis_enabled is False
    assert settings.gmail_integration_configured()
    assert settings.model_copy(update={"google_pubsub_subscription": None}).gmail_integration_configured() == (environment != "staging")
    enabled = config_from_settings(settings.model_copy(update={"email_body_analysis_enabled": True}))
    assert enabled.body_analysis_enabled is True
    if environment == "staging":
        for change in (
            {"staging_backend_origin": None},
            {"google_pubsub_audience": "https://different.example.test"},
            {"email_webhook_public_url": "https://agisnet.example.test/wrong"},
            {"google_pubsub_topic": "projects/another/topics/test"},
            {"google_pubsub_subscription": None},
            {"google_pubsub_subscription": "projects/another/subscriptions/test"},
            {"google_pubsub_service_account": "agisnet@another.iam.gserviceaccount.com"},
            {"staging_database_name": "another"},
            {"staging_database_host": None},
        ):
            with pytest.raises(ValueError, match="staging"):
                config_from_settings(settings.model_copy(update=change))


def test_staging_rejects_sqlite_for_gmail_storage():
    from agisnet.email.service import config_from_settings

    settings = Settings(
        env="staging", app_token_secret="synthetic-app-token-secret-long-enough-for-tests",
        database_url="sqlite:///synthetic-staging.db",
        email_token_encryption_key=EmailTokenCipher.generate_key(),
        google_oauth_client_id="synthetic-client-id",
        google_oauth_client_secret="synthetic-client-secret",
        google_oauth_redirect_uri="https://agisnet.example.test/v1/email/oauth/callback",
        google_pubsub_topic="projects/synthetic/topics/test",
        google_pubsub_audience="https://agisnet.example.test/v1/email/webhooks/gmail",
        google_pubsub_service_account="agisnet@test-project.iam.gserviceaccount.com",
        email_webhook_public_url="https://agisnet.example.test/v1/email/webhooks/gmail",
    )
    with pytest.raises(ValueError, match="Production and staging Gmail integration requires PostgreSQL"):
        config_from_settings(settings)


def test_staging_rejects_local_http_oauth_callback():
    from agisnet.email.service import config_from_settings

    settings = Settings(
        env="staging", app_token_secret="synthetic-app-token-secret-long-enough-for-tests",
        database_url="postgresql://synthetic-user:synthetic-password@localhost:5432/synthetic-db",
        email_token_encryption_key=EmailTokenCipher.generate_key(),
        google_oauth_client_id="synthetic-client-id",
        google_oauth_client_secret="synthetic-client-secret",
        google_oauth_redirect_uri="http://localhost:8000/v1/email/oauth/callback",
        google_pubsub_topic="projects/synthetic/topics/test",
        google_pubsub_audience="https://localhost/v1/email/webhooks/gmail",
        google_pubsub_service_account="agisnet@test-project.iam.gserviceaccount.com",
        email_webhook_public_url="https://localhost/v1/email/webhooks/gmail",
    )
    with pytest.raises(ValueError, match="not an allowed callback"):
        config_from_settings(settings)


def test_sync_stays_metadata_only_and_explicit_analyze_uses_structured_fields(email_service):
    service, sessions, transport = email_service
    analysis_calls = []
    original_analyzer = service.analysis_service

    class RecordingAnalysisService:
        def analyze_email(self, **kwargs):
            analysis_calls.append(kwargs)
            return original_analyzer.analyze_email(**kwargs)

    service.analysis_service = RecordingAnalysisService()
    owner = "B" * 22
    connection_id = service.complete_oauth(
        state=parse_qs(urlsplit(service.start_oauth(owner)).query)["state"][0], code="synthetic-code",
    )
    with sessions() as db:
        initial = db.scalar(select(GmailMessageRecord).where(GmailMessageRecord.connection_id == connection_id))
        assert initial is not None
        assert initial.completeness == "metadata_only"
        assert initial.analysis_status == "not_analyzed"
        assert initial.analysis_result is None
        assert b"Synthetic Sender" not in initial.sender_ciphertext
        assert b"Synthetic email" not in initial.subject_ciphertext
        assert not hasattr(initial, "body")
    assert not any("format=full" in call[1] for call in transport.calls)

    service.set_full_content_consent(owner, connection_id, True)
    assert service.list_connections(owner)[0]["full_content_consent"] is True
    assert service.list_connections(owner)[0]["cloud_analysis_consent"] is False
    service.set_cloud_analysis_consent(owner, connection_id, True)
    service.set_external_url_analysis_consent(owner, connection_id, True)
    analyzed = service.analyze_message(owner, connection_id, "synthetic-message-1")
    assert analyzed["analysis_status"] == "completed"
    assert analysis_calls == [{
        "sender": "Synthetic Sender <sender@example.test>", "subject": "Synthetic email",
        "body": "Synthetic email asks for an OTP at https://example.test", "allow_cloud_ai": True,
        "allow_external_url_intel": True,
    }]

    # A normal sync stays metadata-only after the per-message analysis.
    assert service.sync_connection(connection_id) == {"processed": 0, "metadata_only": 0}
    with sessions() as db:
        updated = db.scalar(select(GmailMessageRecord).where(GmailMessageRecord.connection_id == connection_id))
        assert updated is not None
        assert updated.completeness == "full_text"
        assert updated.analysis_status == "completed"
        assert updated.analysis_result is not None
    assert any("format=full" in call[1] for call in transport.calls)
    formats = [parse_qs(urlsplit(call[1]).query).get("format", [None])[0]
               for call in transport.calls if "/users/me/messages/synthetic-message-1?" in call[1] and call[0] == "GET"]
    assert "metadata" in formats and "full" in formats
    assert not any("attachments" in call[1] for call in transport.calls)
    message_gets = [call for call in transport.calls if "/users/me/messages/synthetic-message-1?" in call[1]]
    request_fields = [
        (parse_qs(urlsplit(call[1]).query).get("format", [""])[0],
         parse_qs(urlsplit(call[1]).query).get("fields", [""])[0])
        for call in message_gets
    ]
    assert all("body(size,attachmentId,data)" not in fields for fmt, fields in request_fields if fmt == "metadata")
    assert any("body(size,attachmentId,data)" in fields for _, fields in request_fields)
    assert service.list_messages(owner, connection_id)[0]["analysis_result"] is not None

    service.set_full_content_consent(owner, connection_id, False)
    connection = service.list_connections(owner)[0]
    assert connection["cloud_analysis_consent"] is False
    assert connection["external_url_analysis_consent"] is False
    assert connection["full_content_consent"] is False
    with sessions() as db:
        updated = db.scalar(select(GmailMessageRecord).where(GmailMessageRecord.connection_id == connection_id))
        assert updated is not None and updated.analysis_result is None and updated.analysis_status == "not_consented"


def test_message_analysis_requires_full_content_consent_and_does_not_persist_body(email_service):
    service, sessions, transport = email_service
    owner = "M" * 22
    connection_id = service.complete_oauth(
        state=parse_qs(urlsplit(service.start_oauth(owner)).query)["state"][0], code="synthetic-code",
    )
    with pytest.raises(EmailServiceError, match="gmail_full_content_consent_required"):
        service.analyze_message(owner, connection_id, "synthetic-message-1")
    assert not any("format=full" in call[1] for call in transport.calls)

    service.set_full_content_consent(owner, connection_id, True)
    result = service.analyze_message(owner, connection_id, "synthetic-message-1")
    assert result["analysis_status"] == "completed"
    with sessions() as db:
        saved = db.scalar(select(GmailMessageRecord).where(GmailMessageRecord.connection_id == connection_id))
        assert saved is not None
        assert saved.analysis_result is not None
        assert not hasattr(saved, "body")
        assert b"Synthetic email asks" not in (saved.sender_ciphertext or b"")
        assert b"Synthetic email asks" not in (saved.subject_ciphertext or b"")


def _connected_for_analysis(service):
    owner = "G" * 22
    state = parse_qs(urlsplit(service.start_oauth(owner)).query)["state"][0]
    connection = service.complete_oauth(state=state, code="synthetic-code")
    service.set_full_content_consent(owner, connection, True)
    return owner, connection, "synthetic-message-1"


def test_analyze_requires_synced_message_owned_by_install(email_service):
    service, _, transport = email_service
    owner, connection, message = _connected_for_analysis(service)
    before = len(transport.calls)
    for install, identifier in [(owner, "unsynced"), ("H" * 22, message)]:
        with pytest.raises(EmailServiceError) as error:
            service.analyze_message(install, connection, identifier)
        assert error.value.status == 404
    assert len(transport.calls) == before


@pytest.mark.parametrize("phase", ["preflight", "retry"])
def test_revoke_full_consent_before_data_or_retry(email_service, monkeypatch, phase):
    service, _, transport = email_service
    owner, connection, message = _connected_for_analysis(service)
    original = transport.request
    reads = []

    def intercept(method, url, **kwargs):
        if "format=full" in url:
            reads.append(url)
            if len(reads) == 1:
                service.set_full_content_consent(owner, connection, False)
                if phase == "retry":
                    return 503, {}, b"{}"
        return original(method, url, **kwargs)

    monkeypatch.setattr(transport, "request", intercept)
    monkeypatch.setattr("agisnet.email.google_client.time.sleep", lambda _: None)
    with pytest.raises(EmailServiceError, match="gmail_full_content_consent_required"):
        service.analyze_message(owner, connection, message)
    assert len(reads) == 1 and "data" not in parse_qs(urlsplit(reads[0]).query)["fields"][0]
    assert service.list_messages(owner, connection)[0]["analysis_result"] is None


def test_new_sharing_grants_cannot_expand_an_inflight_request(email_service, monkeypatch):
    service, _, _ = email_service
    owner, connection, message = _connected_for_analysis(service)
    read = service.gmail.message_text
    analyze = service.analysis_service.analyze_email

    def grant(*args, **kwargs):
        result = read(*args, **kwargs)
        service.set_cloud_analysis_consent(owner, connection, True)
        service.set_external_url_analysis_consent(owner, connection, True)
        return result

    def check(**kwargs):
        assert not kwargs["allow_cloud_ai"] and not kwargs["allow_external_url_intel"]
        return analyze(**kwargs)

    monkeypatch.setattr(service.gmail, "message_text", grant)
    monkeypatch.setattr(service.analysis_service, "analyze_email", check)
    assert service.analyze_message(owner, connection, message)["analysis_status"] == "completed"


def test_revocation_while_scoring_prevents_stale_write(email_service, monkeypatch):
    service, _, _ = email_service
    owner, connection, message = _connected_for_analysis(service)
    service.set_cloud_analysis_consent(owner, connection, True)
    analyze = service.analysis_service.analyze_email

    def revoke(**kwargs):
        service.set_cloud_analysis_consent(owner, connection, False)
        return analyze(**kwargs)

    monkeypatch.setattr(service.analysis_service, "analyze_email", revoke)
    with pytest.raises(EmailServiceError, match="gmail_consent_changed"):
        service.analyze_message(owner, connection, message)
    assert service.list_messages(owner, connection)[0]["analysis_result"] is None


def test_inbox_failure_and_watch_renewal_do_not_skip_first_page(email_service, monkeypatch):
    service, sessions, _ = email_service

    def timeout(*args, **kwargs):
        raise GmailApiError(504, "google_timeout")

    with monkeypatch.context() as patch:
        patch.setattr(service.gmail, "message_metadata", timeout)
        owner, connection, message = _connected_for_analysis(service)
    assert service.list_connections(owner)[0]["sync_status"] == "failed"
    assert service.list_messages(owner, connection) == []
    with sessions.begin() as db:
        db.get(GmailConnection, connection).watch_expiration_at = datetime.fromtimestamp(service.clock(), timezone.utc)
    assert service.renew_due_watches() == 1
    with sessions() as db:
        assert db.get(GmailConnection, connection).history_cursor is None
    assert service.sync_connection(connection) == {"processed": 1, "metadata_only": 1}
    assert [row["id"] for row in service.list_messages(owner, connection)] == [message]
    with sessions() as db:
        assert db.get(GmailConnection, connection).history_cursor == "100"


def test_timeout_does_not_redisplay_previous_verdict(email_service, monkeypatch):
    service, _, _ = email_service
    owner, connection, message = _connected_for_analysis(service)
    assert service.analyze_message(owner, connection, message)["analysis_result"]

    def timeout(*args, **kwargs):
        raise GmailApiError(504, "google_timeout")

    monkeypatch.setattr(service.gmail, "message_text", timeout)
    with pytest.raises(GmailApiError, match="google_timeout"):
        service.analyze_message(owner, connection, message)
    saved = service.list_messages(owner, connection)[0]
    assert saved["analysis_result"] is None and saved["analysis_status"] == "not_analyzed"


def test_failed_reanalysis_and_reconnect_clear_old_result(email_service):
    service, _, transport = email_service
    owner, connection, message = _connected_for_analysis(service)
    assert service.analyze_message(owner, connection, message)["analysis_result"]
    transport.refresh_error = True
    with pytest.raises(GmailApiError):
        service.analyze_message(owner, connection, message)
    transport.refresh_error = False
    assert service.list_connections(owner)[0]["status"] == "reauth_required"
    assert _connected_for_analysis(service)[1] == connection
    assert service.list_messages(owner, connection)[0]["analysis_result"] is None
    assert service.analyze_message(owner, connection, message)["analysis_result"]
    _connected_for_analysis(service)
    assert service.list_messages(owner, connection)[0]["analysis_result"] is None


def test_revocation_pending_cannot_be_replaced_by_new_oauth(email_service):
    service, _, transport = email_service
    owner, connection, _ = _connected_for_analysis(service)
    transport.fail_revoke = True
    assert service.disconnect(owner, connection) == "revocation_pending"
    with pytest.raises(EmailServiceError, match="gmail_revocation_pending"):
        _connected_for_analysis(service)
    assert service.list_connections(owner)[0]["status"] == "revocation_pending"


@pytest.mark.parametrize("change", [{"access_token": " "}, {"expires_in": 0}, {"expires_in": True},
                                     {"token_type": "other"}, {"scope": "not-gmail"}])
def test_refresh_rejects_invalid_token_response(email_service, monkeypatch, change):
    service, _, transport = email_service
    response = {"access_token": "synthetic", **change}
    monkeypatch.setattr(transport, "request", lambda *a, **kw: (200, {}, json.dumps(response).encode()))
    with pytest.raises(GmailApiError):
        service.oauth.refresh("synthetic")


@pytest.mark.parametrize("page", [{"messages": [{}]}, {"messages": [{"id": ".."}]}, {"messages": None},
                                  {"nextPageToken": ""}, {"nextPageToken": "current"}])
def test_invalid_inbox_page_cannot_advance_cursor(email_service, monkeypatch, page):
    service, _, transport = email_service
    monkeypatch.setattr(transport, "request", lambda *a, **kw: (200, {}, json.dumps(page).encode()))
    with pytest.raises(GmailApiError):
        service.gmail.list_inbox("synthetic", 3, "current")


def test_vanished_message_does_not_block_inbox_sync(email_service, monkeypatch):
    service, _, _ = email_service
    original = service.gmail.message_metadata
    monkeypatch.setattr(service.gmail, "list_inbox", lambda *args: (["gone", "synthetic-message-1"], None))

    def read(token, identifier):
        if identifier == "gone":
            raise GmailApiError(404, "gmail_api_rejected")
        return original(token, identifier)

    monkeypatch.setattr(service.gmail, "message_metadata", read)
    owner, connection, message = _connected_for_analysis(service)
    assert [m["id"] for m in service.list_messages(owner, connection)] == [message]


def test_message_id_validation_rejects_path_input_before_google_calls(email_service):
    service, _, transport = email_service
    owner = "V" * 22
    connection_id = service.complete_oauth(
        state=parse_qs(urlsplit(service.start_oauth(owner)).query)["state"][0], code="synthetic-code",
    )
    service.set_full_content_consent(owner, connection_id, True)
    call_count = len(transport.calls)
    with pytest.raises(EmailServiceError, match="gmail_message_not_found"):
        service.analyze_message(owner, connection_id, "../synthetic-message-1")
    assert len(transport.calls) == call_count


def test_revoked_external_url_consent_is_rechecked_before_analysis(email_service, monkeypatch):
    service, _, _ = email_service
    owner = "U" * 22
    connection_id = service.complete_oauth(
        state=parse_qs(urlsplit(service.start_oauth(owner)).query)["state"][0], code="synthetic-code",
    )
    service.set_full_content_consent(owner, connection_id, True)
    service.set_external_url_analysis_consent(owner, connection_id, True)
    calls = []

    class RecordingAnalysisService:
        def analyze_email(self, **kwargs):
            calls.append(kwargs)
            return AnalysisService(clients=[]).analyze_email(**kwargs)

    service.analysis_service = RecordingAnalysisService()
    original_message_text = service.gmail.message_text

    def revoke_before_analysis(access_token, message_id, **kwargs):
        result = original_message_text(access_token, message_id, **kwargs)
        service.set_external_url_analysis_consent(owner, connection_id, False)
        return result

    monkeypatch.setattr(service.gmail, "message_text", revoke_before_analysis)
    result = service.analyze_message(owner, connection_id, "synthetic-message-1")
    assert result["analysis_status"] == "completed"
    assert calls and calls[0]["allow_external_url_intel"] is False


def test_local_message_search_and_cursor_pagination_do_not_decrypt_body_fields(email_service):
    service, sessions, _ = email_service
    owner = "P" * 22
    connection_id = service.complete_oauth(
        state=parse_qs(urlsplit(service.start_oauth(owner)).query)["state"][0], code="synthetic-code",
    )
    with sessions.begin() as db:
        for suffix, subject, stamp in (("older", "Synthetic Alpha", 1_766_000_000), ("newer", "Synthetic Beta", 1_766_100_000)):
            message_id = f"synthetic-message-{suffix}"
            row = GmailMessageRecord(connection_id=connection_id, gmail_message_id=message_id,
                                     seen_at=datetime.fromtimestamp(stamp, timezone.utc))
            db.add(row)
            db.flush()
            row.sender_ciphertext = service._encrypt_message_field(connection_id, message_id, "sender", "Synthetic sender")
            row.subject_ciphertext = service._encrypt_message_field(connection_id, message_id, "subject", subject)

    searched = service.list_message_page(owner, connection_id, search="beta")
    assert [row["subject"] for row in searched["messages"]] == ["Synthetic Beta"]
    first = service.list_message_page(owner, connection_id, limit=1)
    assert first["next_page_token"]
    second = service.list_message_page(owner, connection_id, limit=1, page_token=first["next_page_token"])
    assert first["messages"][0]["id"] != second["messages"][0]["id"]
    assert second["next_page_token"]

    with pytest.raises(EmailServiceError, match="gmail_page_token_invalid"):
        service.list_message_page(owner, connection_id, page_token="../../invalid")


def test_pubsub_notification_reconciles_same_mailbox_for_every_install(email_service, monkeypatch):
    service, sessions, _ = email_service
    first_owner, second_owner = "1" * 22, "2" * 22
    first_id = service.complete_oauth(
        state=parse_qs(urlsplit(service.start_oauth(first_owner)).query)["state"][0], code="synthetic-code",
    )
    second_id = service.complete_oauth(
        state=parse_qs(urlsplit(service.start_oauth(second_owner)).query)["state"][0], code="synthetic-code",
    )
    assert first_id != second_id
    synced = []
    monkeypatch.setattr(service, "sync_connection", lambda connection_id: synced.append(connection_id))

    assert service.process_pubsub_event("synthetic-multi-install-event", "synthetic@example.test", "103") is True
    assert synced == sorted([first_id, second_id])
    with sessions() as db:
        event = db.scalar(select(GmailWebhookEvent).where(
            GmailWebhookEvent.pubsub_message_id == "synthetic-multi-install-event"))
        assert event is not None and event.status == "processed"


def test_deployment_gate_blocks_body_fetch_even_after_user_consent(email_service):
    service, _, transport = email_service
    owner = "G" * 22
    connection_id = service.complete_oauth(
        state=parse_qs(urlsplit(service.start_oauth(owner)).query)["state"][0], code="synthetic-code",
    )
    service.set_full_content_consent(owner, connection_id, True)
    service.config = EmailServiceConfig(
        service.config.oauth_client_id, service.config.oauth_client_secret, service.config.oauth_redirect_uri,
        service.config.pubsub_topic, service.config.max_messages_per_sync, service.config.retention_days,
        body_analysis_enabled=False,
    )

    with pytest.raises(EmailServiceError, match="gmail_body_analysis_disabled"):
        service.analyze_message(owner, connection_id, "synthetic-message-1")

    assert not any("format=full" in call[1] for call in transport.calls)
    assert not any(call[1].endswith("/token") and call[3].get("grant_type") == "refresh_token" for call in transport.calls)


def test_revoked_refresh_token_marks_connection_reauth_required(email_service):
    service, sessions, transport = email_service
    owner = "N" * 22
    connection_id = service.complete_oauth(
        state=parse_qs(urlsplit(service.start_oauth(owner)).query)["state"][0], code="synthetic-code",
    )
    transport.refresh_error = True
    with pytest.raises(GmailApiError, match="google_reauth_required"):
        service.sync_connection(connection_id)
    with sessions() as db:
        row = db.get(GmailConnection, connection_id)
        assert row is not None and row.status == "reauth_required"


def test_rotated_refresh_token_is_encrypted_and_persisted(email_service):
    service, sessions, transport = email_service
    owner = "R" * 22
    connection_id = service.complete_oauth(
        state=parse_qs(urlsplit(service.start_oauth(owner)).query)["state"][0], code="synthetic-code",
    )
    transport.rotated_refresh_token = "synthetic-rotated-refresh-token"

    service.sync_connection(connection_id)

    with sessions() as db:
        row = db.get(GmailConnection, connection_id)
        assert row is not None
        assert service.cipher.decrypt(
            row.refresh_token_ciphertext,
            associated_data=f"gmail-connection:{connection_id}:refresh-token",
        ) == "synthetic-rotated-refresh-token"
        assert b"synthetic-rotated-refresh-token" not in row.refresh_token_ciphertext


def test_watch_renewal_failures_are_reported_and_persisted(email_service):
    service, sessions, transport = email_service
    owner = "W" * 22
    connection_id = service.complete_oauth(
        state=parse_qs(urlsplit(service.start_oauth(owner)).query)["state"][0], code="synthetic-code",
    )
    with sessions.begin() as db:
        row = db.get(GmailConnection, connection_id)
        assert row is not None
        row.watch_expiration_at = datetime.fromtimestamp(service.clock() - 1, timezone.utc)
    transport.fail_watch = True

    result = service.renew_due_watches_report()

    assert result == {"renewed": 0, "failed": 1}
    with sessions() as db:
        row = db.get(GmailConnection, connection_id)
        assert row is not None
        assert row.sync_status == "failed"
        assert row.last_error_code == "gmail_read_scope_not_granted"


def test_out_of_order_push_and_retry_use_persisted_cursor(email_service, monkeypatch):
    service, sessions, transport = email_service
    connection_id = service.complete_oauth(
        state=parse_qs(urlsplit(service.start_oauth("C" * 22)).query)["state"][0], code="synthetic-code",
    )
    account = "synthetic@example.test"
    assert service.process_pubsub_event("later", account, "102")
    original = service.gmail.history

    def unavailable(*args):
        raise GmailApiError(503, "google_unavailable")

    monkeypatch.setattr(service.gmail, "history", unavailable)
    with pytest.raises(GmailApiError):
        service.process_pubsub_event("earlier", account, "99")
    monkeypatch.setattr(service.gmail, "history", original)
    assert service.process_pubsub_event("earlier", account, "99")
    assert not service.process_pubsub_event("earlier", account, "99")
    urls = [call[1] for call in transport.calls if "/users/me/history?" in call[1]]
    params = parse_qs(urlsplit(urls[-1]).query)
    assert params["startHistoryId"] == ["102"] and params["labelId"] == ["INBOX"]
    with sessions() as db:
        assert db.get(GmailConnection, connection_id).history_cursor == "102"


@pytest.mark.parametrize("result", [{"historyId": "99"}, {"historyId": "101", "history": [{}]}, {}])
def test_history_never_accepts_regression_or_malformed_page(result):
    class InvalidPage:
        def request(self, *args, **kwargs):
            return 200, {}, json.dumps(result).encode()

    with pytest.raises(GmailApiError, match="gmail_invalid_history"):
        GmailApiClient(InvalidPage()).history("synthetic", "100", 10)


def test_pubsub_event_is_deduplicated_and_disconnect_revokes(email_service):
    service, sessions, transport = email_service
    install = "C" * 22
    connection_id = service.complete_oauth(
        state=parse_qs(urlsplit(service.start_oauth(install)).query)["state"][0], code="synthetic-code",
    )
    assert service.process_pubsub_event("synthetic-pubsub-id", "synthetic@example.test", "102") is True
    assert service.process_pubsub_event("synthetic-pubsub-id", "synthetic@example.test", "102") is False
    with sessions() as db:
        assert len(db.scalars(select(GmailWebhookEvent)).all()) == 1
        assert db.scalar(select(GmailWebhookEvent)).status == "processed"
    assert service.disconnect(install, connection_id) == "disconnected"
    assert service.list_connections(install) == []
    with pytest.raises(EmailServiceError, match="gmail_connection_not_found"):
        service.sync_connection(connection_id)
    assert any(call[0] == "POST" and call[1].endswith("/revoke") for call in transport.calls)


def test_failed_remote_revocation_keeps_retryable_revocation_state(email_service):
    service, sessions, transport = email_service
    install = "D" * 22
    connection_id = service.complete_oauth(
        state=parse_qs(urlsplit(service.start_oauth(install)).query)["state"][0], code="synthetic-code",
    )
    transport.fail_revoke = True
    assert service.disconnect(install, connection_id) == "revocation_pending"
    with sessions() as db:
        row = db.get(GmailConnection, connection_id)
        assert row is not None and row.status == "revocation_pending"
        assert row.cloud_analysis_consent is False
    transport.fail_revoke = False
    assert service.retry_pending_revocations() == 1
    with sessions() as db:
        assert db.get(GmailConnection, connection_id) is None


def test_watch_json_reaches_https_transport_on_retry(monkeypatch):
    from agisnet.email.google_client import GoogleHttpsTransport
    from agisnet.providers.transport import HttpResponse

    transport = GoogleHttpsTransport()
    requests = []

    def capture(request):
        requests.append(request)
        return HttpResponse(429 if len(requests) == 1 else 200, body=b"{}")

    monkeypatch.setattr(transport.transport, "send", capture)
    monkeypatch.setattr("agisnet.email.google_client.time.sleep", lambda _: None)
    topic = "projects/synthetic/topics/test"
    GmailApiClient(transport).start_watch("synthetic", topic)
    assert len(requests) == 2
    for request in requests:
        assert request.url.endswith("/users/me/watch") and request.method == "POST"
        assert request.headers["Content-Type"] == "application/json"
        assert json.loads(request.body) == {"topicName": topic, "labelIds": ["INBOX"], "labelFilterBehavior": "include"}


def test_watch_rejects_invalid_expiry_and_history(email_service, monkeypatch):
    service, _, _ = email_service
    for identifier, expiry in [("1", "1"), ("x", "4102444800000"), ("1", "9" * 80)]:
        result = {"historyId": identifier, "expiration": expiry}
        monkeypatch.setattr(service.gmail, "start_watch", lambda *args, result=result: result)
        with pytest.raises(GmailApiError, match="gmail_invalid_watch_response"):
            service._start_watch("unused", "synthetic")


def test_push_integer_history_and_ignored_event_deduplication(email_service):
    service, _, _ = email_service
    data = _b64(json.dumps({"emailAddress": "test@example.test", "historyId": 123}))
    event = parse_pubsub_push({"message": {"messageId": "no-install", "data": data}})
    assert event[-1] == "123"
    assert service.process_pubsub_event(*event) is True
    assert service.process_pubsub_event(*event) is False
    with pytest.raises(EmailServiceError):
        parse_pubsub_push({"message": {"messageId": "bad", "data": data + "!"}})


def test_pubsub_payload_validation_and_email_extraction_skips_attachment():
    message_id, account, history_id = parse_pubsub_push({"message": {
        "messageId": "synthetic-event", "data": _b64(json.dumps({"emailAddress": "SYNTHETIC@example.test", "historyId": "123"})),
    }})
    assert (message_id, account, history_id) == ("synthetic-event", "synthetic@example.test", "123")
    with pytest.raises(EmailServiceError, match="pubsub_payload_invalid"):
        parse_pubsub_push({"message": {"messageId": "x", "data": "not-base64!"}})
    with pytest.raises(EmailServiceError, match="pubsub_payload_invalid"):
        parse_pubsub_push({"message": {"messageId": "x", "data": _b64("[]")}})

    value = extract_message({"payload": {"mimeType": "multipart/mixed", "body": {"size": 0}, "parts": [
        {"mimeType": "text/plain", "body": {"size": len("safe synthetic body"), "data": _b64("safe synthetic body")}},
        {"mimeType": "application/pdf", "filename": "synthetic.pdf", "body": {"size": 13, "data": _b64("secret fixture")}},
    ]}})
    assert value["mime_status"] == "mime_unsupported"
    assert value["body"] == ""
    assert "secret fixture" not in value["body"]


def test_initial_inbox_page_token_is_carried_forward_without_skipping_messages():
    class PagedTransport:
        def __init__(self):
            self.urls = []

        def request(self, method, url, *, headers=(), form=None, timeout=10.0):
            self.urls.append(url)
            if "pageToken=next-page" in url:
                return 200, {}, b'{"messages":[{"id":"synthetic-message-2"}]}'
            return 200, {}, b'{"messages":[{"id":"synthetic-message-1"}],"nextPageToken":"next-page"}'

    transport = PagedTransport()
    client = GmailApiClient(transport)
    first_ids, page_token = client.list_inbox("synthetic-access", 1)
    next_ids, next_token = client.list_inbox("synthetic-access", 1, page_token)
    assert first_ids == ["synthetic-message-1"]
    assert page_token == "next-page"
    assert next_ids == ["synthetic-message-2"]
    assert next_token is None


def test_history_page_token_is_carried_until_the_cursor_can_advance():
    class PagedHistoryTransport:
        def request(self, method, url, *, headers=(), form=None, timeout=10.0):
            if "pageToken=history-next" in url:
                return 200, {}, b'{"historyId":"202","history":[{"messagesAdded":[{"message":{"id":"synthetic-message-2"}}]}]}'
            return 200, {}, b'{"historyId":"201","nextPageToken":"history-next","history":[{"messagesAdded":[{"message":{"id":"synthetic-message-1"}}]}]}'

    client = GmailApiClient(PagedHistoryTransport())
    first_ids, first_cursor, page_token = client.history("synthetic-access", "200", 1)
    next_ids, next_cursor, next_page_token = client.history("synthetic-access", "200", 1, page_token)
    assert first_ids == ["synthetic-message-1"] and first_cursor == "201"
    assert page_token == "history-next"
    assert next_ids == ["synthetic-message-2"] and next_cursor == "202"
    assert next_page_token is None


def test_history_page_accepts_more_added_messages_than_history_record_limit():
    class BurstHistoryTransport:
        def request(self, method, url, *, headers=(), form=None, timeout=10.0):
            messages = ",".join(
                '{"messagesAdded":[{"message":{"id":"synthetic-message-%d"}}]}' % index
                for index in range(1, 4)
            )
            return 200, {}, ('{"historyId":"205","history":[' + messages + ']}').encode()

    ids, cursor, page_token = GmailApiClient(BurstHistoryTransport()).history("synthetic-access", "200", 1)
    assert ids == ["synthetic-message-1", "synthetic-message-2", "synthetic-message-3"]
    assert cursor == "205" and page_token is None


def test_gmail_api_retries_rate_limited_response_without_logging_token(monkeypatch):
    class RateLimitedTransport:
        def __init__(self):
            self.calls = 0
            self.auth_values = []

        def request(self, method, url, *, headers=(), form=None, timeout=10.0):
            self.calls += 1
            self.auth_values.append(dict(headers).get("Authorization"))
            if self.calls == 1:
                return 429, {"Retry-After": "0"}, b'{"error":"synthetic rate limit"}'
            return 200, {}, b'{"emailAddress":"synthetic@example.test","historyId":"123"}'

    monkeypatch.setattr("agisnet.email.google_client.time.sleep", lambda _: None)
    transport = RateLimitedTransport()
    assert GmailApiClient(transport).profile("synthetic-access-token")["historyId"] == "123"
    assert transport.calls == 2
    assert transport.auth_values == ["Bearer synthetic-access-token"] * 2


def test_expired_history_cursor_recovers_with_a_new_initial_scan(email_service):
    service, sessions, transport = email_service
    connection_id = service.complete_oauth(
        state=parse_qs(urlsplit(service.start_oauth("G" * 22)).query)["state"][0], code="synthetic-code",
    )
    transport.history_expired = True
    service.sync_connection(connection_id)
    with sessions() as db:
        row = db.get(GmailConnection, connection_id)
        assert row is not None
        assert row.history_cursor == "100"
        assert row.last_error_code is None
        assert row.sync_status == "metadata_only"
    assert sum("/users/me/profile" in call[1] for call in transport.calls) >= 2


def test_retention_cleanup_removes_old_message_metadata(email_service):
    service, sessions, _ = email_service
    connection_id = service.complete_oauth(
        state=parse_qs(urlsplit(service.start_oauth("H" * 22)).query)["state"][0], code="synthetic-code",
    )
    with sessions.begin() as db:
        row = db.scalar(select(GmailMessageRecord).where(GmailMessageRecord.connection_id == connection_id))
        assert row is not None
        row.seen_at = datetime.fromtimestamp(1_766_275_200 - (31 * 86400), timezone.utc)
    assert service.purge_expired_local_data()["messages"] == 1
    with sessions() as db:
        assert db.scalar(select(GmailMessageRecord).where(GmailMessageRecord.connection_id == connection_id)) is None


def test_user_data_deletion_removes_connections_messages_states_and_webhook_events(email_service):
    service, sessions, _ = email_service
    owner = "J" * 22
    state = parse_qs(urlsplit(service.start_oauth(owner)).query)["state"][0]
    connection_id = service.complete_oauth(state=state, code="synthetic-code")
    service.process_pubsub_event("synthetic-delete-event", "synthetic@example.test", "102")
    assert service.delete_all_user_data(owner) == {"connections_removed": 1, "revocations_pending": 0}
    with sessions() as db:
        assert db.get(GmailConnection, connection_id) is None
        assert db.scalars(select(GmailMessageRecord)).all() == []
        assert db.scalars(select(GmailOAuthState)).all() == []
        assert db.scalars(select(GmailWebhookEvent)).all() == []


def test_watch_renewal_and_periodic_history_reconciliation_recover_missed_pushes(email_service):
    service, sessions, transport = email_service
    connection_id = service.complete_oauth(
        state=parse_qs(urlsplit(service.start_oauth("K" * 22)).query)["state"][0], code="synthetic-code",
    )
    with sessions.begin() as db:
        row = db.get(GmailConnection, connection_id)
        assert row is not None
        row.watch_expiration_at = datetime.fromtimestamp(1_766_275_200 - 1, timezone.utc)
    before = len(transport.calls)
    assert service.renew_due_watches() == 1
    assert any(call[1].endswith("/users/me/watch") for call in transport.calls[before:])
    before = len(transport.calls)
    assert service.sync_all_connected() == {"succeeded": 1, "failed": 0}
    assert any("/users/me/history" in call[1] for call in transport.calls[before:])


def test_oauth_and_cloud_analysis_flow_never_logs_tokens_or_message_content(email_service, caplog):
    caplog.set_level(logging.DEBUG)
    service, _, _ = email_service
    owner = "L" * 22
    connection_id = service.complete_oauth(
        state=parse_qs(urlsplit(service.start_oauth(owner)).query)["state"][0], code="synthetic-code",
    )
    service.set_full_content_consent(owner, connection_id, True)
    service.set_cloud_analysis_consent(owner, connection_id, True)
    service.analyze_message(owner, connection_id, "synthetic-message-1")
    blocked_values = (
        "synthetic-code", "synthetic-access", "synthetic-refresh", "Synthetic Sender",
        "Synthetic email", "Synthetic email asks for an OTP", "sender@example.test",
    )
    assert all(value not in caplog.text for value in blocked_values)
