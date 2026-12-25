"""Graph tokens: delegated via On-Behalf-Of, optionally app-only for company sites.

The incoming MCP token is only ever used as the OBO ``user_assertion`` sent to
Entra ID. It is never sent to Microsoft Graph.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any, Callable, Protocol

import anyio
import jwt
import msal

from .auth import Principal
from .config import Settings
from .credentials import build_client_credential
from .errors import ReauthenticationRequired, UpstreamError
from .observability import TOKEN_CACHE, tracer
from .token_cache import CachedToken, EncryptedTokenCache, cache_key

logger = logging.getLogger(__name__)

REAUTH_ERRORS = frozenset(
    {"interaction_required", "invalid_grant", "consent_required", "login_required"}
)
ADMIN_CONSENT_MISSING = 65001
# invalid_client / certificate not registered / certificate expired …: our
# own configuration is broken, not the user's session.
CLIENT_CONFIG_ERRORS = frozenset({"invalid_client", "unauthorized_client", "client_configuration"})
LOCAL_FALLBACK_MAX = 2048
# A recorded credential error marks the service "not ready" for this long
# unless a fresh token from Entra for the same flow clears it earlier.
CREDENTIAL_ERROR_TTL_SECONDS = 300.0
_APP_ONLY_REJECTED = (
    "Der Dienst erhält kein App-Token für die Unternehmens-Sites. Bitte die IT informieren."
)
APP_ONLY_SCOPES = ["https://graph.microsoft.com/.default"]


class MsalApp(Protocol):
    def acquire_token_on_behalf_of(self, user_assertion: str, scopes: list[str], **kw: Any) -> dict: ...
    def acquire_token_for_client(self, scopes: list[str], **kw: Any) -> dict: ...


class _NoStoreTokenCache(msal.TokenCache):
    """MSAL does not read its cache for OBO but would still store every user's
    tokens in process memory. Our cache lives in Redis, so MSAL stores nothing."""

    def add(self, event: dict, now: int | None = None) -> None:  # noqa: D401
        return None


def default_msal_factory(settings: Settings, *, app_only: bool) -> MsalApp:
    client_id = (settings.app_only_client_id if app_only else None) or settings.client_id
    return msal.ConfidentialClientApplication(
        client_id=client_id,
        client_credential=build_client_credential(settings, app_only=app_only),
        authority=settings.authority,
        token_cache=None if app_only else _NoStoreTokenCache(),
        timeout=settings.graph_timeout_seconds,
    )


class TokenProvider:
    def __init__(
        self,
        settings: Settings,
        cache: EncryptedTokenCache,
        msal_factory: Callable[..., MsalApp] = default_msal_factory,
    ):
        self.settings = settings
        self.cache = cache
        self._factory = msal_factory
        self._apps: dict[bool, MsalApp] = {}
        self._apps_lock = threading.Lock()
        self._limiter = anyio.CapacityLimiter(32)
        self.scopes = list(settings.graph_scopes)
        # Only used while Redis is unavailable, so that an outage does not turn
        # every tool call into a fresh OBO exchange. Per instance, short-lived.
        self._local: dict[str, tuple[float, CachedToken]] = {}
        # flow ("obo" / "app_only") -> (monotonic time, description)
        self._credential_errors: dict[str, tuple[float, str]] = {}

    def credential_errors(self) -> dict[str, str]:
        """Recent credential/configuration errors per flow (for /readyz)."""
        now = time.monotonic()
        return {
            flow: description
            for flow, (at, description) in list(self._credential_errors.items())
            if now - at < CREDENTIAL_ERROR_TTL_SECONDS
        }

    def _record_credential_error(self, flow: str, description: str) -> None:
        self._credential_errors[flow] = (time.monotonic(), description)

    def _app(self, *, app_only: bool) -> MsalApp:
        with self._apps_lock:
            if app_only not in self._apps:
                self._apps[app_only] = self._factory(self.settings, app_only=app_only)
            return self._apps[app_only]

    def invalidate_app_only(self) -> None:
        """Graph rejected the app-only token: start over with a fresh app/token."""
        with self._apps_lock:
            self._apps.pop(True, None)

    def _local_get(self, key: str) -> CachedToken | None:
        entry = self._local.get(key)
        if entry is None:
            return None
        if entry[0] < time.monotonic():
            self._local.pop(key, None)
            return None
        return entry[1]

    def _local_set(self, key: str, token: CachedToken, ttl: int) -> None:
        if ttl <= 0:
            return
        if len(self._local) >= LOCAL_FALLBACK_MAX:
            self._local.pop(next(iter(self._local)))
        self._local[key] = (time.monotonic() + ttl, token)

    def _key(self, principal: Principal) -> str:
        return cache_key(principal.tid, principal.oid, self.scopes)

    async def delegated_token(self, principal: Principal) -> str:
        key = self._key(principal)
        cached = await self.cache.get(key)
        if cached is None and self.cache.degraded():
            cached = self._local_get(key)
        elif self._local and not self.cache.degraded():
            self._local.clear()  # Redis is back: tokens live only there again
        if cached is not None:
            TOKEN_CACHE.labels(result="hit").inc()
            return cached.access_token
        TOKEN_CACHE.labels(result="miss").inc()

        with tracer.start_as_current_span("entra.obo", record_exception=False):
            result = await anyio.to_thread.run_sync(
                self._obo, principal.token, limiter=self._limiter
            )
        token = _token_from_result(result, flow="obo")
        expires_in = int(result.get("expires_in") or 0)
        cached = CachedToken(token, int(time.time()) + expires_in)
        # Capped: Graph tokens are not CAE-enabled here, so a cached token keeps
        # working after an account block until it leaves the cache.
        ttl = min(
            expires_in - self.settings.token_cache_skew_seconds,
            self.settings.token_cache_max_ttl_seconds,
        )
        await self.cache.set(key, cached, ttl_seconds=ttl)
        if self.cache.degraded():
            self._local_set(key, cached, ttl)
        return token

    def _obo(self, assertion: str) -> dict:
        return self._call_msal(
            lambda: self._app(app_only=False).acquire_token_on_behalf_of(
                user_assertion=assertion, scopes=self.scopes
            ),
            flow="obo",
        )

    def _call_msal(self, call: Callable[[], dict], *, flow: str) -> dict:
        try:
            result = call()
        except (TypeError, jwt.PyJWTError) as exc:
            # Signing the client assertion failed: the key itself is unusable
            # (the certificate is already validated at start-up).
            self._record_credential_error(flow, type(exc).__name__)
            logger.error("%s: client credential unusable (%s)", flow, type(exc).__name__)
            return {"error": "client_configuration"}
        except Exception as exc:  # noqa: BLE001 - network, discovery, non-JSON answers: transient
            logger.warning("%s token request failed: %s", flow, type(exc).__name__)
            return {"error": "transport_error"}
        error = result.get("error")
        if error in CLIENT_CONFIG_ERRORS:
            codes = [c for c in result.get("error_codes") or [] if isinstance(c, int)]
            self._record_credential_error(flow, f"{error} {codes}")
        elif "access_token" in result and result.get("token_source") != "cache":
            # Only a fresh answer from Entra for this flow proves the credential.
            self._credential_errors.pop(flow, None)
        return result

    async def invalidate(self, principal: Principal) -> None:
        key = self._key(principal)
        self._local.pop(key, None)
        await self.cache.delete(key)

    async def app_only_token(self) -> str:
        if not self.settings.enable_app_only_company:
            raise RuntimeError("app-only access is disabled")

        def acquire() -> dict:
            return self._call_msal(
                lambda: self._app(app_only=True).acquire_token_for_client(scopes=APP_ONLY_SCOPES),
                flow="app_only",
            )

        with tracer.start_as_current_span("entra.client_credentials", record_exception=False):
            result = await anyio.to_thread.run_sync(acquire, limiter=self._limiter)
        try:
            return _token_from_result(result, flow="app_only")
        except ReauthenticationRequired:
            # invalid_grant/claims for the app itself says nothing about the
            # user's session: never ask the user to sign in again.
            self.invalidate_app_only()
            self._record_credential_error("app_only", str(result.get("error") or "rejected"))
            raise UpstreamError(_APP_ONLY_REJECTED) from None


def _token_from_result(result: dict, *, flow: str) -> str:
    token = result.get("access_token")
    if isinstance(token, str) and token:
        return token
    error = str(result.get("error") or "unknown")
    codes = [c for c in result.get("error_codes") or [] if isinstance(c, int)]
    # Log the error code only; descriptions may contain identifiers.
    logger.warning("%s token request failed: error=%s codes=%s", flow, error, codes)
    if error in CLIENT_CONFIG_ERRORS:
        raise UpstreamError(
            "Der SharePoint-Dienst ist fehlerhaft konfiguriert (Anmeldedaten des Dienstes). "
            "Bitte die IT informieren."
        )
    if ADMIN_CONSENT_MISSING in codes:
        raise UpstreamError(
            "Die Berechtigungen des SharePoint-Dienstes sind nicht freigegeben "
            "(Admin-Consent fehlt). Bitte die IT informieren."
        )
    if error in REAUTH_ERRORS or result.get("claims") or result.get("suberror"):
        raise ReauthenticationRequired()
    raise UpstreamError(
        "Anmeldung bei Microsoft Graph fehlgeschlagen. Bitte später erneut versuchen."
    )
