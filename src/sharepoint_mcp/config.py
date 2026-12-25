from __future__ import annotations

import base64
import re
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict
from typing_extensions import Annotated

GUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
SITE_ID_RE = re.compile(
    r"^(?P<host>[a-z0-9][a-z0-9-]*\.sharepoint\.com),"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12},"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)

_SITE_ID_IN_TEXT = re.compile(
    r"[a-z0-9][a-z0-9-]*\.sharepoint\.com,"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12},"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
)

_PLACEHOLDERS = frozenset({"replace-me", "changeme", "change-me", "secret", "bitte-zufaellig-erzeugen"})

CsvList = Annotated[list[str], NoDecode]


def _split_csv(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    if isinstance(value, (list, tuple)):
        return [str(item).strip() for item in value if str(item).strip()]
    raise ValueError("expected a comma-separated string")


def _read_secret_file(path: str | None) -> str | None:
    if not path:
        return None
    return Path(path).read_text(encoding="utf-8").strip()


class Settings(BaseSettings):
    """Configuration from environment variables only (12-factor).

    Secrets are never read from the image: certificates and keys are mounted
    as files (``CERT_PATH``, ``*_FILE``) or injected as env by the secret store.
    """

    # hide_input_in_errors: a failed validation must not echo secrets to the log.
    model_config = SettingsConfigDict(extra="ignore", case_sensitive=False, hide_input_in_errors=True)

    # --- Entra ID / incoming tokens -------------------------------------
    tenant_id: str
    client_id: str
    allowed_audience: CsvList = Field(default_factory=list)
    allowed_tenant_ids: CsvList = Field(default_factory=list)
    required_scope: str = "Mcp.Tools.Read"
    required_app_role: str | None = None
    required_group_ids: CsvList = Field(default_factory=list)
    allowed_client_app_ids: CsvList = Field(default_factory=list)
    accept_v1_tokens: bool = True
    clock_skew_seconds: int = Field(default=60, ge=0, le=300)
    authority_host: str = "login.microsoftonline.com"
    jwks_cache_seconds: int = Field(default=12 * 3600, ge=60)
    jwks_min_refresh_interval_seconds: int = Field(default=300, ge=1)

    # --- Client credential for OBO (no client secret) --------------------
    cert_path: str | None = None
    cert_password_file: str | None = None
    federated_token_file: str | None = None
    # Optional separate app registration for app-only access (Sites.Selected),
    # so that the delegated app's certificate alone never yields data.
    app_only_client_id: str | None = None
    app_only_cert_path: str | None = None
    app_only_cert_password_file: str | None = None

    # --- Graph ------------------------------------------------------------
    graph_base_url: str = "https://graph.microsoft.com/v1.0"
    graph_scopes: CsvList = Field(
        default_factory=lambda: [
            "https://graph.microsoft.com/Sites.Read.All",
            "https://graph.microsoft.com/Files.Read.All",
        ]
    )
    graph_timeout_seconds: float = Field(default=30.0, gt=0, le=120)
    graph_connect_timeout_seconds: float = Field(default=5.0, gt=0, le=30)
    graph_max_retries: int = Field(default=3, ge=0, le=6)
    graph_max_retry_after_seconds: float = Field(default=30.0, ge=0, le=120)
    graph_max_concurrency: int = Field(default=64, ge=1, le=1024)
    sharepoint_hostname: str | None = None
    search_region: str | None = None

    # --- Zones --------------------------------------------------------------
    company_site_ids: CsvList = Field(default_factory=list)
    enable_app_only_company: bool = False
    enable_write_tools: bool = False

    # --- Content limits -----------------------------------------------------
    max_content_chars: int = Field(default=100_000, ge=1_000, le=2_000_000)
    max_file_bytes: int = Field(default=20 * 1024 * 1024, ge=1024)
    max_uncompressed_bytes: int = Field(default=200 * 1024 * 1024, ge=1024)
    max_pdf_pages: int = Field(default=300, ge=1)
    max_sheet_rows: int = Field(default=5_000, ge=1)
    max_sheet_cols: int = Field(default=100, ge=1, le=16_384)
    max_sheets: int = Field(default=50, ge=1)
    max_extracted_chars: int = Field(default=2_000_000, ge=10_000)
    # Each conversion runs in a child process with these limits (sandbox.py).
    # Container memory must cover ~300 MiB + concurrency × conversion memory.
    conversion_timeout_seconds: float = Field(default=20.0, gt=0, le=600)
    conversion_memory_mb: int = Field(default=512, ge=128, le=8192)
    max_concurrent_conversions: int = Field(default=3, ge=1, le=64)
    max_conversions_per_user: int = Field(default=1, ge=1, le=64)
    blocked_sensitivity_labels: CsvList = Field(default_factory=list)

    # --- Redis / cache / rate limits -------------------------------------
    redis_url: SecretStr
    token_cache_encryption_key: SecretStr | None = None
    token_cache_encryption_key_file: str | None = None
    token_cache_skew_seconds: int = Field(default=300, ge=30)
    # Upper bound for cached Graph tokens: limits how long a cached token
    # outlives an account block or session revocation in Entra ID.
    token_cache_max_ttl_seconds: int = Field(default=900, ge=60, le=3600)
    rate_limit_per_minute: int = Field(default=60, ge=1)
    max_concurrent_tool_calls: int = Field(default=128, ge=1)
    tool_queue_timeout_seconds: float = Field(default=10.0, gt=0)

    # --- HTTP server ----------------------------------------------------------
    mcp_host: str = "0.0.0.0"
    mcp_port: int = Field(default=8000, ge=1, le=65535)
    mcp_path: str = "/mcp"
    mcp_log_level: str = "info"
    mcp_allowed_hosts: CsvList = Field(
        default_factory=lambda: [
            "localhost", "localhost:8000", "127.0.0.1", "127.0.0.1:8000",
            "mcp-sharepoint", "mcp-sharepoint:8000",
        ]
    )
    public_base_url: str | None = None
    max_request_body_bytes: int = Field(default=1024 * 1024, ge=1024)
    # initialize / tools/list / ping are tiny; unauthenticated bodies stay small.
    max_unauthenticated_body_bytes: int = Field(default=64 * 1024, ge=1024)
    # Longer than the client's idle timeout, otherwise reused connections race
    # against the server closing them (sporadic connection resets under load).
    mcp_keepalive_seconds: int = Field(default=75, ge=1, le=600)
    # Unauthenticated requests must deliver their body within this time.
    request_body_timeout_seconds: float = Field(default=10.0, gt=0, le=120)
    # Optional uvicorn limit_concurrency (0 = off). Off by default: idle
    # connections count against it, so it turns a connection flood into a
    # complete 503 outage. Use a reverse proxy or a dedicated network instead.
    mcp_limit_concurrency: int = Field(default=0, ge=0)
    # Downloads held in memory at once per instance (each up to MAX_FILE_BYTES).
    max_concurrent_downloads: int = Field(default=8, ge=1, le=256)

    # --- Observability --------------------------------------------------------
    metrics_port: int = Field(default=9464, ge=0, le=65535)
    # Interface for /metrics (unauthenticated): bind to the internal interface
    # if the container has more than one network.
    metrics_host: str = Field(default="0.0.0.0", min_length=1)
    # How the user principal name appears in the audit log (DSGVO):
    # plain, hash (HMAC with the audit key, still correlatable) or omit.
    audit_upn_mode: Literal["plain", "hash", "omit"] = "plain"
    # oid: plain or hash (HMAC, still correlatable per user).
    audit_oid_mode: Literal["plain", "hash"] = "plain"
    audit_hash_key: SecretStr | None = None
    audit_hash_key_file: str | None = None

    @field_validator(
        "allowed_audience", "allowed_tenant_ids", "required_group_ids",
        "allowed_client_app_ids", "graph_scopes",
        "blocked_sensitivity_labels", "mcp_allowed_hosts",
        mode="before",
    )
    @classmethod
    def _csv(cls, value: object) -> list[str]:
        return _split_csv(value)

    @field_validator("app_only_client_id")
    @classmethod
    def _optional_guid(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        if not GUID_RE.match(value.strip()):
            raise ValueError("must be a GUID")
        return value.strip().lower()

    @field_validator("tenant_id", "client_id")
    @classmethod
    def _guid(cls, value: str) -> str:
        value = value.strip()
        if not GUID_RE.match(value):
            raise ValueError("must be a GUID")
        return value.lower()

    @field_validator("mcp_path")
    @classmethod
    def _path(cls, value: str) -> str:
        normalized = "/" + value.strip().strip("/")
        return normalized if normalized != "/" else "/mcp"

    @field_validator("company_site_ids", mode="before")
    @classmethod
    def _site_ids(cls, value: object) -> list[str]:
        # Site IDs contain commas themselves, so entries are found by pattern;
        # separators may be ';', whitespace or ','.
        if isinstance(value, (list, tuple)):
            value = ";".join(str(item) for item in value)
        text = str(value or "").lower()
        found = _SITE_ID_IN_TEXT.findall(text)
        if _SITE_ID_IN_TEXT.sub("", text).strip(" ,;\n\t"):
            raise ValueError(
                "COMPANY_SITE_IDS entries must look like "
                "'<host>.sharepoint.com,<site-collection-guid>,<web-guid>'"
            )
        return list(dict.fromkeys(found))

    @model_validator(mode="after")
    def _derive_and_check(self) -> "Settings":
        if not self.allowed_audience:
            self.allowed_audience = [f"api://{self.client_id}", self.client_id]
        if not self.allowed_tenant_ids:
            self.allowed_tenant_ids = [self.tenant_id]
        self.allowed_tenant_ids = [item.lower() for item in self.allowed_tenant_ids]

        hosts = {SITE_ID_RE.match(item).group("host") for item in self.company_site_ids}  # type: ignore[union-attr]
        if self.sharepoint_hostname:
            self.sharepoint_hostname = self.sharepoint_hostname.strip().lower()
        elif len(hosts) == 1:
            self.sharepoint_hostname = hosts.pop()
        if not self.sharepoint_hostname or not re.fullmatch(
            r"[a-z0-9][a-z0-9-]*\.sharepoint\.com", self.sharepoint_hostname
        ):
            raise ValueError(
                "SHAREPOINT_HOSTNAME (e.g. contoso.sharepoint.com) is required "
                "unless it can be derived from COMPANY_SITE_IDS"
            )
        foreign = [
            item for item in self.company_site_ids
            if not item.startswith(self.sharepoint_hostname + ",")
        ]
        if foreign:
            raise ValueError("COMPANY_SITE_IDS must belong to SHAREPOINT_HOSTNAME")

        if self.enable_write_tools:
            raise ValueError(
                "ENABLE_WRITE_TOOLS=true is not supported in this version "
                "(write tools are not implemented yet)"
            )
        if self.enable_app_only_company and not self.company_site_ids:
            raise ValueError("ENABLE_APP_ONLY_COMPANY requires COMPANY_SITE_IDS")
        if bool(self.app_only_client_id) != bool(self.app_only_cert_path):
            raise ValueError("APP_ONLY_CLIENT_ID and APP_ONLY_CERT_PATH must be set together")
        if self.app_only_client_id and self.app_only_client_id == self.client_id:
            raise ValueError("APP_ONLY_CLIENT_ID must differ from CLIENT_ID")
        if not self.graph_base_url.startswith("https://graph.microsoft.com/"):
            raise ValueError("GRAPH_BASE_URL must point to https://graph.microsoft.com/")
        return self

    # --- derived values -------------------------------------------------------

    @property
    def onedrive_hostname(self) -> str:
        assert self.sharepoint_hostname
        tenant = self.sharepoint_hostname.split(".", 1)[0]
        return f"{tenant}-my.sharepoint.com"

    @property
    def allowed_outbound_hosts(self) -> frozenset[str]:
        """Every host the server may contact over HTTP (SSRF allowlist)."""
        assert self.sharepoint_hostname
        return frozenset({
            "graph.microsoft.com",
            self.sharepoint_hostname,
            self.onedrive_hostname,
            self.authority_host,
        })

    @property
    def app_id_uri(self) -> str:
        return f"api://{self.client_id}"

    @property
    def full_required_scope(self) -> str:
        return f"{self.app_id_uri}/{self.required_scope}"

    @property
    def jwks_url(self) -> str:
        return f"https://{self.authority_host}/{self.tenant_id}/discovery/v2.0/keys"

    @property
    def authority(self) -> str:
        return f"https://{self.authority_host}/{self.tenant_id}"

    def token_cache_keys(self) -> list[bytes]:
        raw = _read_secret_file(self.token_cache_encryption_key_file)
        if raw is None and self.token_cache_encryption_key is not None:
            raw = self.token_cache_encryption_key.get_secret_value()
        if not raw:
            raise ValueError(
                "TOKEN_CACHE_ENCRYPTION_KEY or TOKEN_CACHE_ENCRYPTION_KEY_FILE is required"
            )
        keys: list[bytes] = []
        for item in _split_csv(raw):
            key = base64.b64decode(item, validate=True)
            if len(key) != 32:
                raise ValueError("token cache keys must be 32 random bytes, base64-encoded")
            keys.append(key)
        return keys

    def audit_key(self) -> str:
        """Key for the audit query hashes. Required: without it short queries
        can be recovered from the hashes by a dictionary attack."""
        raw = _read_secret_file(self.audit_hash_key_file)
        if raw is None and self.audit_hash_key is not None:
            raw = self.audit_hash_key.get_secret_value()
        raw = (raw or "").strip().lstrip("\ufeff").strip()
        if (
            len(raw) < 32
            or len(set(raw)) < 10  # e.g. "aaaa…" or "0000…"
            or raw.lower() in _PLACEHOLDERS
            or "bitte" in raw.lower()
        ):
            raise ValueError(
                "AUDIT_HASH_KEY oder AUDIT_HASH_KEY_FILE fehlt oder ist zu schwach "
                "(mindestens 32 zufällige Zeichen, z. B. openssl rand -hex 32)"
            )
        return raw

    def cert_password(self) -> str | None:
        return _read_secret_file(self.cert_password_file)

    def app_only_cert_password(self) -> str | None:
        return _read_secret_file(self.app_only_cert_password_file)


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
