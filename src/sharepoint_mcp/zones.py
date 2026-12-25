"""Data zones: personal content vs. curated company sites.

``CompanySites`` holds the allowlist from ``COMPANY_SITE_IDS`` and caches the
(non-personal) site URLs and drive IDs of those sites per instance.

``AppOnlyGraph`` is the only way app-only tokens reach Graph. It refuses every
path that is not below an allowlisted site or one of its drives, so app-only
access can never touch ``/me``, other users, search or foreign sites.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable
from urllib.parse import unquote

from .errors import (
    AccessDenied,
    NotFound,
    ReauthenticationRequired,
    Throttled,
    UpstreamError,
    UserFacingError,
)
from .graph import GraphClient
from .validation import seg

logger = logging.getLogger(__name__)

CACHE_SECONDS = 3600
# Transient failures (throttling, 5xx) are retried after a short while instead
# of being kept for an hour, and are cached negatively for that while so that
# an outage does not trigger a reload on every request.
RETRY_SECONDS = 60
MAX_KNOWN_DRIVES = 10_000

# List templates that may be read with the app-only token. Hidden lists and
# system lists (access requests, sharing links, Preservation Hold Library …)
# carry their own permissions and are never treated as company content.
APP_ONLY_LIST_TEMPLATES = frozenset({
    "genericList", "documentLibrary", "webPageLibrary", "pictureLibrary", "announcements",
    "contacts", "events", "tasks", "links", "issueTracking", "customGridList",
    "discussionBoard", "survey",
})
_LIBRARY_TEMPLATES = frozenset({"documentLibrary", "webPageLibrary", "pictureLibrary"})


def list_readable(list_info: object, *, app_only: bool) -> bool:
    """One rule for listing and reading SharePoint lists (and their drives)."""
    if not isinstance(list_info, dict) or list_info.get("hidden"):
        return False
    return not app_only or list_info.get("template") in APP_ONLY_LIST_TEMPLATES


class Zone(str, Enum):
    PERSONAL = "personal"
    COMPANY = "company"


@dataclass(frozen=True)
class SiteInfo:
    id: str
    name: str
    web_url: str


class CompanySites:
    def __init__(self, site_ids: list[str], *, app_only: bool = False):
        self.site_ids = frozenset(site_ids)
        self.app_only = app_only
        self._order = list(site_ids)
        self._info: dict[str, SiteInfo] = {}
        self._drives: dict[str, str] = {}
        # drive id -> company site id, or None for drives known to be personal;
        # filled by classify_drive() (drive ownership never changes).
        self._known_drives: dict[str, str | None] = {}
        self._expires_at = 0.0
        self._lock = asyncio.Lock()

    def is_company_site(self, site_id: str) -> bool:
        return site_id.lower() in self.site_ids

    def _fresh(self) -> bool:
        return time.monotonic() < self._expires_at

    async def resolve(self, graph: "GraphClient | AppOnlyGraph", token: str) -> list[SiteInfo]:
        """Look up name/webUrl/drives of the company sites.

        The data describes sites everybody may read, so it is cached per
        instance regardless of which (authorised) token resolved it.
        """
        if not self.site_ids:
            return []
        if not self._fresh():
            async with self._lock:
                if not self._fresh():
                    await self._load(graph, token)
        return [self._info[s] for s in self._order if s in self._info]

    async def _load(self, graph: "GraphClient | AppOnlyGraph", token: str) -> None:
        info: dict[str, SiteInfo] = {}
        drives: dict[str, str] = {}
        transient = denied = False
        for site_id in self._order:
            try:
                site = await graph.get_json(
                    f"/sites/{seg(site_id)}", token,
                    params={"$select": "id,displayName,name,webUrl"},
                )
                site_drives = await self._library_drives(graph, token, site_id)
            except UserFacingError as exc:
                if isinstance(exc, (Throttled, UpstreamError)):
                    transient = True
                else:  # 401/403/404: says something about this token, not the site
                    denied = True
                logger.warning(
                    "company site %s not resolvable (%s)", site_id, type(exc).__name__
                )
                # Keep the last known data of this site (it describes a site
                # everybody may read) rather than dropping it.
                if site_id in self._info:
                    info[site_id] = self._info[site_id]
                    drives.update({d: s for d, s in self._drives.items() if s == site_id})
                continue
            info[site_id] = SiteInfo(
                id=site_id,
                name=str(site.get("displayName") or site.get("name") or ""),
                web_url=str(site.get("webUrl") or "").rstrip("/"),
            )
            drives.update({drive: site_id for drive in site_drives})
        self._info, self._drives = info, drives
        if denied and not self.app_only:
            # A user without rights on a company site must not empty or shrink
            # the shared cache for everybody: reload with the next request.
            self._expires_at = 0.0
        elif transient or denied:
            self._expires_at = time.monotonic() + RETRY_SECONDS
        else:
            self._expires_at = time.monotonic() + CACHE_SECONDS

    async def _library_drives(
        self, graph: "GraphClient | AppOnlyGraph", token: str, site_id: str
    ) -> list[str]:
        """Drive IDs of the site's visible document libraries.

        Read via the lists (not /drives), so that hidden libraries such as the
        Preservation Hold Library never count as company content.
        """
        payload = await graph.get_json(
            f"/sites/{seg(site_id)}/lists", token, params={"$select": "id,list", "$top": "200"}
        )
        drive_ids: list[str] = []
        for entry in payload.get("value", []):
            list_info = entry.get("list") if isinstance(entry.get("list"), dict) else None
            list_id = str(entry.get("id") or "")
            if (
                not list_id
                or not list_readable(list_info, app_only=self.app_only)
                or (list_info or {}).get("template") not in _LIBRARY_TEMPLATES
            ):
                continue
            try:
                drive = await graph.get_json(
                    f"/sites/{seg(site_id)}/lists/{seg(list_id)}/drive", token,
                    params={"$select": "id"},
                )
            except (AccessDenied, NotFound):
                continue
            if drive.get("id"):
                drive_ids.append(str(drive["id"]))
        return drive_ids

    async def site_of_drive(
        self, drive_id: str, graph: "GraphClient | AppOnlyGraph", token: str
    ) -> str | None:
        await self.resolve(graph, token)
        return self._drives.get(drive_id) or self._known_drives.get(drive_id)

    def known_drive(self, drive_id: str) -> bool:
        return drive_id in self._drives or drive_id in self._known_drives

    def classify_drive(self, drive_id: str, sharepoint_ids: object) -> str | None:
        """Remember to which company site (if any) a drive belongs, from the
        drive's ``sharePointIds`` (siteId = site collection, webId = web)."""
        site: str | None = None
        if isinstance(sharepoint_ids, dict):
            collection = str(sharepoint_ids.get("siteId") or "").lower()
            web = str(sharepoint_ids.get("webId") or "").lower()
            for site_id in self._order:
                _host, site_collection, site_web = site_id.split(",")
                if site_collection == collection and site_web == web:
                    site = site_id
                    break
        if len(self._known_drives) >= MAX_KNOWN_DRIVES:
            self._known_drives.pop(next(iter(self._known_drives)))
        self._known_drives[drive_id] = site
        return site

    def allowed_drive_ids(self) -> frozenset[str]:
        # Only drives from the filtered library listing: app-only access never
        # extends to drives that were classified some other way.
        return frozenset(self._drives)


_UNAUTHORIZED_APP_ONLY = (
    "Der Dienst hat keinen Zugriff mehr auf die Unternehmens-Sites (App-only). "
    "Bitte die IT informieren."
)


class AppOnlyGraph:
    """Graph access with the app-only token, restricted to company sites."""

    def __init__(
        self,
        graph: GraphClient,
        company: CompanySites,
        on_unauthorized: Callable[[], None] | None = None,
    ):
        self._graph = graph
        self._company = company
        self._on_unauthorized = on_unauthorized

    def _check(self, path: str) -> None:
        """Segment-wise allowlist: /sites/<company site>/… or /drives/<company drive>/…"""
        if not path.startswith("/") or any(ch in path for ch in "?#\\"):
            raise AccessDenied()
        segments = [unquote(part) for part in path[1:].split("/")]
        if len(segments) < 2 or any(
            seg_ in ("", ".", "..") or any(ch in seg_ for ch in "/\\%")
            for seg_ in segments
        ):
            raise AccessDenied()
        kind, ident, rest = segments[0], segments[1], segments[2:]
        if kind == "sites":
            # /sites/<id>, /sites/<id>/drive/…, /sites/<id>/lists/… – no
            # subsites (/sites/<id>/sites/…) and no other drives of the site.
            allowed = ident.lower() in self._company.site_ids and (
                not rest or rest[0] in ("drive", "lists")
            )
        elif kind == "drives":
            allowed = ident in self._company.allowed_drive_ids() and (
                not rest or rest[0] in ("items", "root")
            )
        else:
            allowed = False
        if not allowed:
            raise AccessDenied()

    def _unauthorized(self) -> UpstreamError:
        # A 401 here concerns the app's own token, not the user's: drop the
        # app-only token instead of asking the user to sign in again.
        if self._on_unauthorized is not None:
            self._on_unauthorized()
        return UpstreamError(_UNAUTHORIZED_APP_ONLY)

    async def get_json(self, path: str, token: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._check(path)
        try:
            return await self._graph.get_json(path, token, params=params)
        except ReauthenticationRequired:
            raise self._unauthorized() from None

    async def download(self, path: str, token: str, max_bytes: int) -> bytes:
        self._check(path)
        try:
            return await self._graph.download(path, token, max_bytes)
        except ReauthenticationRequired:
            raise self._unauthorized() from None

    async def post_json(self, *_: Any, **__: Any) -> dict[str, Any]:
        raise AccessDenied()
