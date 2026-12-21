"""Compatibility import for Gmail route wiring, kept outside the service layer."""
from ..api.app import create_gmail_router

__all__ = ["create_gmail_router"]
