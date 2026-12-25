"""HTTP access to Microsoft Graph.

* Outbound allowlist (SSRF): only https to graph.microsoft.com, the tenant's
  SharePoint hosts and the Entra login host, enforced for every request
  including redirects.
* Timeouts on every request, bounded concurrency per instance.
* 429/503/504: honour ``Retry-After``, otherwise exponential backoff with jitter.
* Errors are mapped to user-facing messages; raw Graph payloads stay in the log.
"""

from __future__ import annotations

import asyncio
import email.utils
import logging
import math
import random
import time
from typing import Any, Awaitable, Callable

import httpx

from .config import Settings
from .errors import (
    AccessDenied,
    InvalidInput,
    NotFound,
    OutboundHostBlocked,
    ReauthenticationRequired,
    Throttled,
    UpstreamError,
)
from .observability import GRAPH_LATENCY, GRAPH_REQUESTS, GRAPH_THROTTLED, tracer

logger = logging.getLogger(__name__)

RETRY_STATUSES = frozenset({429, 503, 504})


class ContentTooLarge(Exception):
    pass


def make_http_client(settings: Settings) -> httpx.AsyncClient:
    allowed = settings.allowed_outbound_hosts

    async def guard(request: httpx.Request) -> None:
        if request.url.scheme != "https" or request.url.host not in allowed:
            logger.error("blocked outbound request to %s", request.url.host)
            raise OutboundHostBlocked(request.url.host)

    return httpx.AsyncClient(
        timeout=httpx.Timeout(
            settings.graph_timeout_seconds, connect=settings.graph_connect_timeout_seconds
        ),
        limits=httpx.Limits(
            max_connections=settings.graph_max_concurrency * 2,
            max_keepalive_connections=settings.graph_max_concurrency,
        ),
        follow_redirects=True,
        max_redirects=3,
        event_hooks={"request": [guard]},
        headers={"User-Agent": "mcp-sharepoint"},
    )


def _retry_after_seconds(response: httpx.Response) -> float | None:
    value = response.headers.get("retry-after")
    if not value:
        return None
    try:
        seconds = float(value)
    except ValueError:
        try:
            parsed = email.utils.parsedate_to_datetime(value)
            seconds = parsed.timestamp() - time.time()
        except (ValueError, TypeError, OverflowError, IndexError):
            return None  # unparsable: fall back to exponential backoff
    if not math.isfinite(seconds):
        return None
    return max(0.0, seconds)


def _json_object(response: httpx.Response) -> dict[str, Any]:
    """Graph answers JSON objects; anything else is an upstream fault."""
    try:
        payload = response.json()
    except (ValueError, httpx.DecodingError):  # non-JSON or corrupt encoded body
        raise UpstreamError() from None
    if not isinstance(payload, dict):
        raise UpstreamError()
    return payload


class GraphClient:
    def __init__(
        self,
        settings: Settings,
        http: httpx.AsyncClient,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ):
        self.settings = settings
        self._http = http
        self._sleep = sleep
        self._semaphore = asyncio.Semaphore(settings.graph_max_concurrency)
        self._base = settings.graph_base_url.rstrip("/")

    def url(self, path: str) -> str:
        if not path.startswith("/") or "://" in path:
            raise ValueError("Graph paths must be relative and start with '/'")
        return self._base + path

    async def get_json(
        self, path: str, token: str, params: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        response = await self._send("GET", path, token, params=params)
        return _json_object(response)

    async def post_json(self, path: str, token: str, body: dict[str, Any]) -> dict[str, Any]:
        response = await self._send("POST", path, token, json=body, retry_transport=False)
        return _json_object(response)

    async def download(self, path: str, token: str, max_bytes: int) -> bytes:
        """Stream a file; abort as soon as ``max_bytes`` is exceeded."""
        url = self.url(path)
        for attempt in range(self.settings.graph_max_retries + 1):
            try:
                async with self._semaphore:
                    started = time.perf_counter()
                    async with self._http.stream(
                        "GET", url, headers=self._headers(token)
                    ) as response:
                        GRAPH_LATENCY.observe(time.perf_counter() - started)
                        GRAPH_REQUESTS.labels(status=str(response.status_code)).inc()
                        if response.is_success:
                            chunks: list[bytes] = []
                            size = 0
                            async for chunk in response.aiter_bytes():
                                size += len(chunk)
                                if size > max_bytes:
                                    raise ContentTooLarge()
                                chunks.append(chunk)
                            return b"".join(chunks)
                        await response.aread()
            except (OutboundHostBlocked, httpx.TooManyRedirects, httpx.DecodingError):
                # Redirect to a host outside the allowlist (e.g. an unlisted
                # Multi-Geo host), a redirect loop or a corrupt encoded body.
                raise UpstreamError() from None
            except httpx.TransportError as exc:
                GRAPH_REQUESTS.labels(status="transport_error").inc()
                logger.warning("graph download transport error: %s", type(exc).__name__)
                if attempt < self.settings.graph_max_retries:
                    await self._sleep(0.5 * (2 ** attempt))
                    continue
                raise UpstreamError(
                    "SharePoint ist nicht erreichbar. Bitte später erneut versuchen."
                ) from None
            delay = self._retry_delay(response, attempt)
            if delay is None:
                self._raise_for_status(response)
            await self._sleep(delay)  # type: ignore[arg-type]
        raise Throttled()

    def _headers(self, token: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {token}", "Accept": "application/json"}

    def _retry_delay(self, response: httpx.Response, attempt: int) -> float | None:
        if response.status_code not in RETRY_STATUSES:
            return None
        GRAPH_THROTTLED.labels(status=str(response.status_code)).inc()
        if attempt >= self.settings.graph_max_retries:
            raise Throttled()
        retry_after = _retry_after_seconds(response)
        if retry_after is not None:
            if retry_after > self.settings.graph_max_retry_after_seconds:
                raise Throttled()
            return retry_after
        backoff = min(self.settings.graph_max_retry_after_seconds, 0.5 * (2 ** attempt))
        return backoff + random.uniform(0, 0.25)

    async def _send(
        self, method: str, path: str, token: str, *, retry_transport: bool = True, **kwargs: Any
    ) -> httpx.Response:
        url = self.url(path)
        headers = self._headers(token)
        for attempt in range(self.settings.graph_max_retries + 1):
            with tracer.start_as_current_span("graph.request", record_exception=False) as span:
                span.set_attribute("http.request.method", method)
                started = time.perf_counter()
                try:
                    async with self._semaphore:
                        response = await self._http.request(method, url, headers=headers, **kwargs)
                except (OutboundHostBlocked, httpx.TooManyRedirects, httpx.DecodingError):
                    raise UpstreamError() from None
                except httpx.TransportError as exc:
                    GRAPH_REQUESTS.labels(status="transport_error").inc()
                    logger.warning("graph transport error: %s", type(exc).__name__)
                    if retry_transport and attempt < self.settings.graph_max_retries:
                        await self._sleep(0.5 * (2 ** attempt))
                        continue
                    raise UpstreamError(
                        "SharePoint ist nicht erreichbar. Bitte später erneut versuchen."
                    ) from None
                GRAPH_LATENCY.observe(time.perf_counter() - started)
                GRAPH_REQUESTS.labels(status=str(response.status_code)).inc()
                span.set_attribute("http.response.status_code", response.status_code)
            if response.is_success:
                return response
            delay = self._retry_delay(response, attempt)
            if delay is None:
                self._raise_for_status(response)
            await self._sleep(delay)  # type: ignore[arg-type]
        raise Throttled()

    def _raise_for_status(self, response: httpx.Response) -> None:
        status = response.status_code
        code = ""
        try:
            payload = response.json()
        except (ValueError, httpx.DecodingError):
            payload = None
        if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
            code = str(payload["error"].get("code") or "")[:100]
        logger.info(
            "graph error status=%s code=%s request_id=%s",
            status, code, response.headers.get("request-id", ""),
        )
        if status == 401:
            raise ReauthenticationRequired()
        if status == 403:
            raise AccessDenied()
        if status == 404:
            raise NotFound()
        if status in (400, 422):
            raise InvalidInput("SharePoint hat die Anfrage als ungültig abgelehnt.")
        if status in RETRY_STATUSES:
            raise Throttled()
        raise UpstreamError()
