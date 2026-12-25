"""One error shape for every failure: {"error": {"code", "message", "request_id"}}. Messages are static: they never echo input."""
from __future__ import annotations

from typing import Dict, Optional

from fastapi.responses import JSONResponse

MESSAGES: Dict[str, str] = {
    "invalid_request": "The request body is not valid.",
    "empty_message": "The message is empty.",
    "message_too_long": "The message is longer than this server accepts.",
    "payload_too_large": "The request is larger than this server accepts.",
    "unsupported_media_type": "Send the request as application/json.",
    "unauthorized": "Authentication is required.",
    "rate_limited": "Too many requests. Try again later.",
    "busy": "The server is busy. Try again shortly.",
    "auth_not_configured": "The server is not configured to accept requests yet.",
    "gmail_not_configured": "Gmail is not enabled on this server. An operator must complete the Gmail service configuration.",
    "not_found": "Not found.",
    "method_not_allowed": "Method not allowed.",
    "internal_error": "Something went wrong. Nothing was stored.",
    "http_error": "The request could not be processed.",
}


class ApiError(Exception):
    def __init__(self, status: int, code: str, headers: Optional[Dict[str, str]] = None, fields: Optional[list] = None) -> None:
        super().__init__(code)
        self.status, self.code, self.headers, self.fields = status, code, headers or {}, fields


def error_response(status: int, code: str, request_id: str, headers: Optional[Dict[str, str]] = None,
                   fields: Optional[list] = None) -> JSONResponse:
    body: Dict[str, object] = {"code": code, "message": MESSAGES.get(code, MESSAGES["http_error"]), "request_id": request_id}
    if fields:
        body["fields"] = fields
    return JSONResponse({"error": body}, status_code=status, headers=headers or None)
