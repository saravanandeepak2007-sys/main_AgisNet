"""Environment-based configuration with strict secret handling.

Rules enforced here
  * Every credential is a ``pydantic.SecretStr``: it prints as ``**********`` in repr/str/dumps.
  * Validation errors never echo the offending value (``hide_input_in_errors``), so a typo in a
    key cannot leak it into a traceback or a log.
  * A blank key means "provider not configured" (later: result UNKNOWN, never "safe").
    Obvious placeholders ("your_key_here", "changeme", "<key>") are rejected loudly.
  * ``AGISNET_ENV=prod`` and ``AGISNET_ENV=staging`` require a strong app-token secret and forbid DEBUG logs.
  * Secrets are read from real environment variables first, then from an optional ``.env`` file
    that lives next to ``pyproject.toml`` and is git-ignored.
"""
from __future__ import annotations

import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional

from pydantic import AliasChoices, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from .fingerprint import configure_fingerprint_key
from .redaction import default_redactor

BACKEND_ROOT = Path(__file__).resolve().parents[2]

# provider name -> Settings attribute that holds its credential
PROVIDER_KEY_FIELDS: Dict[str, str] = {
    "web_risk": "web_risk_api_key",
    "urlhaus": "urlhaus_auth_key",
    "virustotal": "virustotal_api_key",
    "urlscan": "urlscan_api_key",
}
EMAIL_SECRET_FIELDS = (
    "database_url", "email_token_encryption_key", "email_token_encryption_keys", "google_oauth_client_secret",
)
SECRET_FIELDS = tuple(PROVIDER_KEY_FIELDS.values()) + ("gemini_api_key", "google_safe_browsing_api_key", "app_token_secret") + EMAIL_SECRET_FIELDS

_PLACEHOLDER = re.compile(
    r"^(?:your[\w\-]*|changeme|change[-_]me|replace[-_]?me|todo|none|null|xxx+|\*+|<.*>|\.\.\.+|example|test|secret|password)$",
    re.IGNORECASE,
)
_SAFE_SECRET_CHARS = re.compile(r"^[\x21-\x7e]+$")  # printable ASCII, no whitespace/control chars


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="AGISNET_",
        env_file=str(BACKEND_ROOT / ".env"),
        env_file_encoding="utf-8-sig",
        case_sensitive=False,
        extra="ignore",
        hide_input_in_errors=True,
    )

    # --- runtime -------------------------------------------------------------------------
    env: Literal["dev", "test", "staging", "prod"] = "dev"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    log_format: Literal["text", "json"] = "text"
    log_file: Optional[Path] = None
    log_max_bytes: int = Field(default=5_000_000, ge=100_000, le=100_000_000)
    log_backup_count: int = Field(default=5, ge=1, le=50)

    # --- existing ML project (read-only; used from Step 4) -------------------------------------
    ml_project_root: Optional[Path] = None

    # --- optional URL ML provider (Step 4). OFF by default; never loads a model at start-up ---------
    url_ml_enabled: bool = False
    # Folder of the (future, verified) model artifacts. Absolute, or relative to ml_project_root.
    # NOT checked for existence here: the provider resolves it lazily and reports a safe status instead.
    url_ml_model_dir: Optional[Path] = None

    # --- secrets (SecretStr => masked everywhere) ----------------------------------------------
    virustotal_api_key: Optional[SecretStr] = None
    web_risk_api_key: Optional[SecretStr] = None
    urlhaus_auth_key: Optional[SecretStr] = None
    urlscan_api_key: Optional[SecretStr] = None
    # Existing private .env names are unprefixed. Accept both those names and prefixed deployment names.
    gemini_api_key: Optional[SecretStr] = Field(default=None, validation_alias=AliasChoices("GEMINI_API_KEY", "AGISNET_GEMINI_API_KEY", "gemini_api_key"))
    google_safe_browsing_api_key: Optional[SecretStr] = Field(
        default=None, validation_alias=AliasChoices("GOOGLE_SAFE_BROWSING_API_KEY", "AGISNET_GOOGLE_SAFE_BROWSING_API_KEY", "google_safe_browsing_api_key")
    )
    web_risk_enabled: bool = False
    urlhaus_enabled: bool = False
    virustotal_enabled: bool = False
    urlscan_enabled: bool = False
    safe_browsing_enabled: bool = False
    gemini_enabled: bool = False
    gemini_model: str = Field(default="gemini-4-hydrogen", min_length=1, max_length=80)
    app_token_secret: Optional[SecretStr] = None

    # --- Gmail integration. Disabled unless the full configuration is present ---------------------
    database_url: Optional[SecretStr] = None
    staging_backend_origin: Optional[str] = None
    staging_database_host: Optional[str] = None
    staging_database_name: Optional[str] = None
    staging_google_project_id: Optional[str] = None
    email_token_encryption_key: Optional[SecretStr] = None
    email_token_encryption_keys: Optional[SecretStr] = None
    email_token_encryption_active_key_id: str = "legacy"
    google_oauth_client_id: Optional[str] = None
    google_oauth_client_secret: Optional[SecretStr] = None
    google_oauth_redirect_uri: Optional[str] = None
    google_pubsub_topic: Optional[str] = None
    google_pubsub_subscription: Optional[str] = None
    google_pubsub_audience: Optional[str] = None
    google_pubsub_service_account: Optional[str] = None
    email_webhook_public_url: Optional[str] = None
    # Message bodies remain unreadable unless an operator explicitly enables this deployment gate.
    email_body_analysis_enabled: bool = False
    email_max_messages_per_sync: int = Field(default=100, ge=1, le=500)
    email_sync_retention_days: int = Field(default=30, ge=1, le=365)

    # --- limits (consumed from Step 2 onwards) ---------------------------------------------------
    provider_timeout_seconds: float = Field(default=4.0, ge=0.5, le=30.0)
    total_deadline_seconds: float = Field(default=8.0, ge=1.0, le=60.0)
    max_urls_per_message: int = Field(default=5, ge=1, le=20)
    max_message_chars: int = Field(default=5000, ge=100, le=20000)

    # --- HTTP API (Step 7) ---------------------------------------------------------------------
    api_host: str = Field(default="127.0.0.1", min_length=1, max_length=253)  # loopback by default; use a TLS reverse proxy to expose
    api_port: int = Field(default=8000, ge=1, le=65535)
    max_request_bytes: int = Field(default=65536, ge=1024, le=1_048_576)
    rate_limit_per_minute: int = Field(default=30, ge=1, le=10_000, description="Per authenticated install")
    rate_limit_burst: int = Field(default=10, ge=1, le=1000)
    auth_fail_limit_per_minute: int = Field(default=20, ge=1, le=1000, description="Failed-auth attempts per client address")
    max_concurrent_analyses: int = Field(default=8, ge=1, le=100)
    revoked_install_ids: str = Field(default="", max_length=20000, description="Comma-separated install ids to refuse")

    # ---------------------------------------------------------------------------------------
    @field_validator(*SECRET_FIELDS, mode="before")
    @classmethod
    def _clean_secret(cls, v: Any) -> Any:
        if v is None:
            return None
        raw = v.get_secret_value() if isinstance(v, SecretStr) else v
        if not isinstance(raw, str):
            raise ValueError("must be a string")
        raw = raw.strip()
        if raw == "":
            return None  # blank == not configured
        if _PLACEHOLDER.match(raw):
            raise ValueError("looks like a placeholder; set a real value or leave it blank")
        if not _SAFE_SECRET_CHARS.match(raw):
            raise ValueError("contains whitespace or non-printable/non-ASCII characters")
        if not 8 <= len(raw) <= 512:
            raise ValueError("must be between 8 and 512 characters")
        return raw

    @field_validator("revoked_install_ids", mode="after")
    @classmethod
    def _revoked_ids_shape(cls, v: str) -> str:
        for part in (p.strip() for p in v.split(",")):
            if part and not re.fullmatch(r"[A-Za-z0-9_\-]{22}", part):
                raise ValueError("revoked_install_ids must be comma-separated 22-character install ids")
        return v

    @field_validator("log_level", mode="before")
    @classmethod
    def _upper_level(cls, v: Any) -> Any:
        return v.strip().upper() if isinstance(v, str) else v

    @field_validator("env", "log_format", mode="before")
    @classmethod
    def _lower(cls, v: Any) -> Any:
        return v.strip().lower() if isinstance(v, str) else v

    @field_validator("log_file", "ml_project_root", "url_ml_model_dir", mode="before")
    @classmethod
    def _blank_path_is_none(cls, v: Any) -> Any:
        if isinstance(v, str) and v.strip() == "":
            return None
        return v

    @field_validator("ml_project_root", mode="after")
    @classmethod
    def _ml_root_exists(cls, v: Optional[Path]) -> Optional[Path]:
        if v is None:
            return None
        v = v.expanduser().resolve()
        if not v.is_dir():
            raise ValueError(f"directory does not exist: {v}")
        return v

    @model_validator(mode="after")
    def _deployment_guards(self) -> "Settings":
        if self.env in {"prod", "staging"}:
            if self.app_token_secret is None or len(self.app_token_secret.get_secret_value()) < 32:
                raise ValueError("AGISNET_APP_TOKEN_SECRET (>= 32 chars) is required when AGISNET_ENV=prod or staging")
            if self.log_level == "DEBUG":
                raise ValueError("AGISNET_LOG_LEVEL=DEBUG is not allowed when AGISNET_ENV=prod or staging")
        if self.total_deadline_seconds < self.provider_timeout_seconds:
            raise ValueError("total_deadline_seconds must be >= provider_timeout_seconds")
        return self

    def gmail_integration_configured(self) -> bool:
        return all((
            self.database_url,
            self.email_token_encryption_key or self.email_token_encryption_keys,
            self.google_oauth_client_id,
            self.google_oauth_client_secret,
            self.google_oauth_redirect_uri,
            self.google_pubsub_topic,
            self.env != "staging" or self.google_pubsub_subscription,
            self.google_pubsub_audience,
            self.google_pubsub_service_account,
            self.email_webhook_public_url,
        ))

    # ---------------------------------------------------------------------------------------
    def secret_values(self) -> List[str]:
        """Raw secret strings. ONLY for the redactor registry - never log or return these."""
        out: List[str] = []
        for name in SECRET_FIELDS:
            val = getattr(self, name)
            if val is not None:
                secret = val.get_secret_value()
                out.append(secret)
                if name == "email_token_encryption_keys":
                    out.extend(
                        entry.partition("=")[2]
                        for entry in secret.split(",")
                        if "=" in entry and entry.partition("=")[2]
                    )
        return out

    def revoked_install_set(self) -> "frozenset[str]":
        return frozenset(p.strip() for p in self.revoked_install_ids.split(",") if p.strip())

    def auth_configured(self) -> bool:
        """API tokens can only be signed/verified with a strong secret (>= 32 chars) in EVERY environment."""
        return self.app_token_secret is not None and len(self.app_token_secret.get_secret_value()) >= 32

    def configured_providers(self) -> Dict[str, bool]:
        return {p: getattr(self, attr) is not None for p, attr in PROVIDER_KEY_FIELDS.items()}

    def safe_summary(self) -> Dict[str, Any]:
        """Booleans and non-sensitive values only - safe to print or log."""
        return {
            "env": self.env,
            "log_level": self.log_level,
            "log_format": self.log_format,
            "log_to_file": self.log_file is not None,
            "ml_project_root_set": self.ml_project_root is not None,
            "url_ml_enabled": self.url_ml_enabled,
            "safe_browsing_enabled": self.safe_browsing_enabled,
            "web_risk_enabled": self.web_risk_enabled,
            "urlhaus_enabled": self.urlhaus_enabled,
            "virustotal_enabled": self.virustotal_enabled,
            "urlscan_enabled": self.urlscan_enabled,
            "gemini_enabled": self.gemini_enabled,
            "url_ml_model_dir_set": self.url_ml_model_dir is not None,
            "providers_configured": self.configured_providers(),
            "app_token_secret_set": self.app_token_secret is not None,
            "provider_timeout_seconds": self.provider_timeout_seconds,
            "total_deadline_seconds": self.total_deadline_seconds,
            "max_urls_per_message": self.max_urls_per_message,
            "max_message_chars": self.max_message_chars,
            "auth_configured": self.auth_configured(),
            "max_request_bytes": self.max_request_bytes,
            "rate_limit_per_minute": self.rate_limit_per_minute,
            "max_concurrent_analyses": self.max_concurrent_analyses,
            "revoked_install_count": len(self.revoked_install_set()),
            "gmail_integration_configured": self.gmail_integration_configured(),
            "email_database_configured": self.database_url is not None,
        }


def _activate(settings: Settings) -> Settings:
    """Make a loaded Settings object known to the redactor and the fingerprint helper."""
    default_redactor.register_secrets(settings.secret_values())
    configure_fingerprint_key(settings.app_token_secret)
    return settings


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    if os.getenv("AGISNET_ENV", "").strip().lower() == "staging":
        return _activate(Settings(_env_file=None))
    settings = Settings()
    if settings.env == "staging" or settings.staging_backend_origin:
        raise ValueError("Export AGISNET_ENV=staging and isolated staging settings explicitly")
    return _activate(settings)


def reset_settings_cache() -> None:
    get_settings.cache_clear()
