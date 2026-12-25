"""Resource-server side of the MCP: validate Entra ID access tokens.

Only tokens issued *for this MCP* (audience = our App ID URI / client ID) with
the delegated scope ``Mcp.Tools.Read`` are accepted. Tokens for Microsoft Graph
or any other audience are rejected, and the incoming token is never forwarded
downstream; it is only used as the OBO user assertion.
"""

from __future__ import annotations

import asyncio
import contextvars
import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any

import anyio
import httpx
import jwt
from jwt import PyJWK
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .audit import AuditRecord, audit_auth_failure
from .config import GUID_RE, Settings
from .observability import AUTH_FAILURES

logger = logging.getLogger(__name__)

PRINCIPAL_SCOPE_KEY = "sharepoint_mcp.principal"
# Early error responses close the connection: the unread rest of a request
# body must not keep it open (slow-drip connections).
_CLOSE = {"Connection": "close"}
PUBLIC_METHODS = frozenset({"initialize", "notifications/initialized", "ping", "tools/list"})
MAX_TOKEN_LENGTH = 16 * 1024
GRAPH_AUDIENCES = frozenset({
    "https://graph.microsoft.com",
    "https://graph.microsoft.com/",
    "00000003-0000-0000-c000-000000000000",
})

current_principal: contextvars.ContextVar["Principal | None"] = contextvars.ContextVar(
    "current_principal", default=None
)


@dataclass(frozen=True)
class Principal:
    tid: str
    oid: str
    upn: str
    scopes: frozenset[str]
    roles: frozenset[str]
    client_app_id: str
    expires_at: int
    token: str = field(repr=False)


class InvalidToken(Exception):
    """Internal reason is logged, never returned to the client."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class JwksCache:
    """Signing keys of the tenant, cached per instance.

    * Keys are refreshed after ``ttl`` seconds; until the refresh succeeds the
      known keys keep working (stale-while-revalidate, refresh in background).
    * An unknown ``kid`` (key rotation) triggers a refresh, rate-limited to one
      per ``min_refresh`` seconds so random ``kid`` values cannot hammer Entra.
    * After a failed fetch, fetching pauses: without any keys for 1, 2, 4 …
      up to ``failure_backoff`` seconds (fast recovery after a cold start),
      with keys for ``failure_backoff`` seconds. Only one fetch runs at a time,
      outside of any lock.
    * Keys older than ``ttl + max_stale`` are no longer trusted, even if Entra
      stays unreachable (bounds the use of keys Microsoft may have revoked).
    """

    def __init__(
        self,
        http: httpx.AsyncClient,
        url: str,
        ttl: float,
        min_refresh: float,
        failure_backoff: float = 30.0,
        max_stale: float = 24 * 3600.0,
    ):
        self._http = http
        self._url = url
        self._ttl = ttl
        self._min_refresh = min_refresh
        self._failure_backoff = failure_backoff
        self._max_stale = max_stale
        self._failures = 0
        self._keys: dict[str, PyJWK] = {}
        self._fetched_at = 0.0
        self._last_attempt = float("-inf")
        self._last_failure = float("-inf")
        self._inflight: asyncio.Task[None] | None = None

    def _stale(self) -> bool:
        return not self._keys or time.monotonic() - self._fetched_at >= self._ttl

    def _expired(self) -> bool:
        return bool(self._keys) and time.monotonic() - self._fetched_at >= self._ttl + self._max_stale

    def _backoff(self) -> float:
        if self._keys:
            return self._failure_backoff
        return min(self._failure_backoff, 2.0 ** max(self._failures - 1, 0))

    def _may_fetch(self, *, force: bool) -> bool:
        now = time.monotonic()
        if now - self._last_failure < self._backoff():
            return False
        return not (force and now - self._last_attempt < self._min_refresh)

    async def _refresh(self, *, force: bool, wait: bool = True) -> None:
        if self._inflight is None or self._inflight.done():
            if not self._may_fetch(force=force):
                return
            self._last_attempt = time.monotonic()
            self._inflight = asyncio.get_running_loop().create_task(self._fetch())
        if wait:
            await asyncio.shield(self._inflight)

    async def _fetch(self) -> None:
        try:
            response = await self._http.get(self._url, timeout=10.0)
            response.raise_for_status()
            keys: dict[str, PyJWK] = {}
            for item in response.json().get("keys", []):
                if item.get("kty") != "RSA" or item.get("use", "sig") != "sig":
                    continue
                kid = item.get("kid")
                if not kid:
                    continue
                try:
                    keys[kid] = PyJWK(item, algorithm="RS256")
                except jwt.PyJWTError:
                    continue
        except Exception as exc:  # noqa: BLE001 - HTTP, JSON, guard; never crash the task
            self._fetch_failed()
            logger.warning("JWKS refresh failed: %s", type(exc).__name__)
            return
        if keys:
            self._keys = keys
            self._fetched_at = time.monotonic()
            self._failures = 0
        else:
            self._fetch_failed()
            logger.warning("JWKS refresh returned no usable keys")

    def _fetch_failed(self) -> None:
        now = time.monotonic()
        self._failures += 1
        self._last_failure = now
        # A failed attempt must not block the next rotation check for the full
        # min_refresh: allow it again once the failure backoff has passed.
        self._last_attempt = min(self._last_attempt, now - self._min_refresh + self._backoff())

    async def get_key(self, kid: str) -> PyJWK | None:
        if self._expired():
            await self._refresh(force=False)
            if self._expired():
                return None
        key = self._keys.get(kid)
        if key is not None:
            if self._stale():
                await self._refresh(force=False, wait=False)
            return key
        # Unknown kid: key rotation, or no keys loaded yet.
        await self._refresh(force=bool(self._keys))
        return self._keys.get(kid)

    async def ready(self) -> bool:
        if self._stale():
            await self._refresh(force=False)
        return bool(self._keys) and not self._expired()


class TokenValidator:
    def __init__(self, settings: Settings, jwks: JwksCache):
        self.settings = settings
        self.jwks = jwks
        self._audiences = list(settings.allowed_audience)
        self._issuers_v2 = {
            tid: f"https://{settings.authority_host}/{tid}/v2.0"
            for tid in settings.allowed_tenant_ids
        }
        self._issuers_v1 = {
            tid: f"https://sts.windows.net/{tid}/" for tid in settings.allowed_tenant_ids
        }

    async def validate(self, token: str) -> Principal:
        if not token or len(token) > MAX_TOKEN_LENGTH:
            raise InvalidToken("malformed")
        try:
            header = jwt.get_unverified_header(token)
            unverified = jwt.decode(token, options={"verify_signature": False})
        except jwt.PyJWTError:
            raise InvalidToken("malformed") from None

        # Cheap pre-checks before any key lookup. Graph tokens carry a "nonce"
        # header and the Graph audience; both are refused outright.
        if header.get("alg") != "RS256":
            raise InvalidToken("algorithm")
        aud = unverified.get("aud")
        audiences = [str(a) for a in aud] if isinstance(aud, list) else [str(aud or "")]
        if any(a.lower().rstrip("/") in GRAPH_AUDIENCES for a in audiences) or "nonce" in header:
            raise InvalidToken("graph_token")
        if not any(a in self._audiences for a in audiences):
            raise InvalidToken("audience")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise InvalidToken("malformed")

        key = await self.jwks.get_key(kid)
        if key is None:
            raise InvalidToken("unknown_key")
        try:
            claims: dict[str, Any] = jwt.decode(
                token,
                key=key.key,
                algorithms=["RS256"],
                audience=self._audiences,
                leeway=self.settings.clock_skew_seconds,
                options={
                    "require": ["exp", "nbf", "iat", "iss", "aud", "tid", "oid"],
                    "verify_iss": False,  # checked below against the tid allowlist
                },
            )
        except jwt.ExpiredSignatureError:
            raise InvalidToken("expired") from None
        except jwt.ImmatureSignatureError:
            raise InvalidToken("not_yet_valid") from None
        except jwt.InvalidAudienceError:
            raise InvalidToken("audience") from None
        except jwt.InvalidSignatureError:
            raise InvalidToken("signature") from None
        except jwt.PyJWTError:
            raise InvalidToken("invalid") from None

        tid = str(claims.get("tid", "")).lower()
        if tid not in self.settings.allowed_tenant_ids:
            raise InvalidToken("tenant")
        issuer = claims.get("iss")
        valid_issuers = {self._issuers_v2[tid]}
        if self.settings.accept_v1_tokens:
            valid_issuers.add(self._issuers_v1[tid])
        if issuer not in valid_issuers:
            raise InvalidToken("issuer")

        if claims.get("idtyp") == "app" or "scp" not in claims:
            raise InvalidToken("app_token")
        scopes = frozenset(str(claims.get("scp", "")).split())
        if self.settings.required_scope not in scopes:
            raise InvalidToken("scope")

        roles = frozenset(claims.get("roles") or [])
        if self.settings.required_app_role and self.settings.required_app_role not in roles:
            raise InvalidToken("role")
        if self.settings.required_group_ids:
            groups = {str(g).lower() for g in claims.get("groups") or []}
            if not groups & {g.lower() for g in self.settings.required_group_ids}:
                # Group overage (_claim_names) also lands here: use an app role instead.
                raise InvalidToken("group")

        client_app = str(claims.get("azp") or claims.get("appid") or "")
        if self.settings.allowed_client_app_ids and client_app.lower() not in {
            c.lower() for c in self.settings.allowed_client_app_ids
        }:
            raise InvalidToken("client_app")

        oid = str(claims.get("oid", ""))
        if not GUID_RE.match(oid):
            raise InvalidToken("subject")

        return Principal(
            tid=tid,
            oid=oid.lower(),
            upn=str(claims.get("preferred_username") or claims.get("upn") or ""),
            scopes=scopes,
            roles=roles,
            client_app_id=client_app,
            expires_at=int(claims["exp"]),
            token=token,
        )


def _base_url(settings: Settings, scope: Scope) -> str | None:
    if settings.public_base_url:
        return settings.public_base_url.rstrip("/")
    host = Request(scope).headers.get("host", "")
    if host and host in settings.mcp_allowed_hosts:
        return f"{scope.get('scheme', 'http')}://{host}"
    return None


def protected_resource_metadata(settings: Settings, scope: Scope) -> dict[str, Any]:
    """RFC 9728 document. Entra ID is the authorization server."""
    base = _base_url(settings, scope) or ""
    return {
        "resource": f"{base}{settings.mcp_path}",
        "resource_name": "SharePoint MCP",
        "authorization_servers": [
            f"https://{settings.authority_host}/{settings.tenant_id}/v2.0"
        ],
        "scopes_supported": [settings.full_required_scope],
        "bearer_methods_supported": ["header"],
    }


def _www_authenticate(settings: Settings, scope: Scope, *, token_supplied: bool) -> str:
    parts = ['Bearer realm="mcp-sharepoint"']
    base = _base_url(settings, scope)
    if base:
        parts.append(
            f'resource_metadata="{base}/.well-known/oauth-protected-resource"'
        )
    parts.append(f'scope="{settings.full_required_scope}"')
    if token_supplied:
        parts.append('error="invalid_token"')
    return ", ".join(parts)


class AuthMiddleware:
    """Guards the MCP endpoint.

    * A supplied bearer token must always be valid, otherwise 401.
    * Without a token only the static discovery methods (``initialize``,
      ``tools/list``, ``ping``) are let through; they expose no data.
    * Everything else, in particular ``tools/call``, needs a valid user token.
    """

    def __init__(self, app: ASGIApp, settings: Settings, validator: TokenValidator):
        self.app = app
        self.settings = settings
        self.validator = validator

    def _is_mcp_path(self, path: str) -> bool:
        mcp_path = self.settings.mcp_path
        return path == mcp_path or path.startswith(mcp_path + "/")

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not self._is_mcp_path(scope.get("path", "")):
            await self.app(scope, receive, send)
            return
        # Stateless JSON transport: only POST is meaningful. GET would open a
        # server-sent-event stream that no limit or audit covers; DELETE ends
        # sessions that do not exist. The MCP spec allows 405 for both.
        if scope.get("method") != "POST":
            response = JSONResponse(
                {"error": "method_not_allowed"}, status_code=405,
                headers={"Allow": "POST", **_CLOSE},
            )
            await response(scope, receive, send)
            return

        header = Request(scope).headers.get("authorization")
        if header is not None:
            scheme, _, token = header.partition(" ")
            if scheme.lower() != "bearer" or not token.strip():
                await self._reject(scope, receive, send, "malformed", token_supplied=True)
                return
            try:
                principal = await self.validator.validate(token.strip())
            except InvalidToken as exc:
                await self._reject(scope, receive, send, exc.reason, token_supplied=True)
                return
            # The body is read here under the same time limit as without a
            # token (no slow-drip bodies), then handed to the app unchanged.
            body = await self._bounded_body(
                scope, receive, send, self.settings.max_request_body_bytes
            )
            if body is None:
                return
            _audit_malformed_tool_calls(body, principal)
            scope[PRINCIPAL_SCOPE_KEY] = principal
            reset = current_principal.set(principal)
            try:
                await self.app(scope, _replay(body, receive), send)
            finally:
                current_principal.reset(reset)
            return

        body = await self._bounded_body(
            scope, receive, send, self.settings.max_unauthenticated_body_bytes
        )
        if body is None:
            return
        if not _only_public_methods(body):
            await self._reject(scope, receive, send, "missing", token_supplied=False)
            return
        await self.app(scope, _replay(body, receive), send)

    async def _bounded_body(
        self, scope: Scope, receive: Receive, send: Send, limit: int
    ) -> bytes | None:
        """Read the whole body within the time limit; answers 408/413 itself
        and returns None if the request is finished."""
        try:
            with anyio.fail_after(self.settings.request_body_timeout_seconds):
                body = await self._read_body(receive, limit)
        except TimeoutError:
            response = JSONResponse({"error": "request_timeout"}, status_code=408, headers=_CLOSE)
            await response(scope, receive, send)
            return None
        if body is None:
            response = JSONResponse({"error": "request_too_large"}, status_code=413, headers=_CLOSE)
            await response(scope, receive, send)
            return None
        return body

    async def _read_body(self, receive: Receive, limit: int) -> bytes | None:
        chunks: list[bytes] = []
        size = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                break
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > limit:
                return None
            chunks.append(chunk)
            if not message.get("more_body", False):
                break
        return b"".join(chunks)

    async def _reject(
        self, scope: Scope, receive: Receive, send: Send, reason: str, *, token_supplied: bool
    ) -> None:
        AUTH_FAILURES.labels(reason=reason).inc()
        audit_auth_failure(reason)
        response = JSONResponse(
            {"error": "unauthorized"},
            status_code=401,
            headers={
                "WWW-Authenticate": _www_authenticate(
                    self.settings, scope, token_supplied=token_supplied
                ),
                **_CLOSE,
            },
        )
        await response(scope, receive, send)


def _only_public_methods(body: bytes) -> bool:
    """Fail closed: anything unexpected counts as 'needs a token'."""
    try:
        payload = json.loads(body)
        messages = payload if isinstance(payload, list) else [payload]
        if not messages:
            return False
        return all(
            isinstance(message, dict)
            and isinstance(method := message.get("method"), str)
            and method in PUBLIC_METHODS
            for message in messages
        )
    except Exception:  # noqa: BLE001 - ValueError, RecursionError, ...
        return False


def _audit_malformed_tool_calls(body: bytes, principal: Principal) -> None:
    """tools/call messages the MCP SDK rejects before any handler runs (params
    missing or not an object) would otherwise leave no audit trace."""
    try:
        payload = json.loads(body)
    except Exception:  # noqa: BLE001 - the SDK answers malformed JSON itself
        return
    for message in payload if isinstance(payload, list) else [payload]:
        if not isinstance(message, dict) or message.get("method") != "tools/call":
            continue
        params = message.get("params")
        if (
            isinstance(params, dict)
            and isinstance(params.get("name"), str)
            and isinstance(params.get("arguments", {}), (dict, type(None)))
        ):
            continue
        record = AuditRecord(tool="<invalid>")
        record.tid, record.oid, record.upn = principal.tid, principal.oid, principal.upn
        record.emit("invalid_input")


def _replay(body: bytes, receive: Receive) -> Receive:
    sent = False

    async def replay() -> Message:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return await receive()

    return replay
