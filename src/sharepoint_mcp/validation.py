"""Strict input validation. Every ID that ends up in a Graph URL passes here."""

from __future__ import annotations

import re
import unicodedata
from datetime import date
from urllib.parse import parse_qs, quote, urlparse

from .config import GUID_RE, SITE_ID_RE
from .errors import InvalidInput

DRIVE_ID_RE = re.compile(r"^b![A-Za-z0-9_-]{20,200}$")
ITEM_ID_RE = re.compile(r"^[A-Za-z0-9!_-]{1,200}$")
FILE_TYPE_RE = re.compile(r"^[a-z0-9]{1,10}$")
FIELD_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
CURSOR_RE = re.compile(r"^[A-Za-z0-9!$%&'()*+,\-./:;=?@_~]{1,2048}$")
MAX_QUERY_LENGTH = 500

DRIVE_ALIASES = frozenset({"me"})


def site_id(value: str, *, hostname: str) -> str:
    value = (value or "").strip().lower()
    match = SITE_ID_RE.match(value)
    if not match or match.group("host") != hostname:
        raise InvalidInput(
            "Ungültige site_id. Erwartet wird die Graph-Site-ID "
            "'<host>.sharepoint.com,<guid>,<guid>' aus list_sites oder search."
        )
    return value


def drive_id(value: str) -> str:
    value = (value or "").strip()
    if value in DRIVE_ALIASES or DRIVE_ID_RE.match(value):
        return value
    raise InvalidInput("Ungültige drive_id. Erwartet wird z. B. 'b!…' oder 'me'.")


def item_id(value: str) -> str:
    value = (value or "").strip()
    if not ITEM_ID_RE.match(value):
        raise InvalidInput("Ungültige item_id.")
    return value


def list_id(value: str) -> str:
    value = (value or "").strip()
    if not GUID_RE.match(value):
        raise InvalidInput("Ungültige list_id (GUID erwartet).")
    return value.lower()


def file_type(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip().lower().lstrip(".")
    if not FILE_TYPE_RE.match(value):
        raise InvalidInput("Ungültiger file_type, z. B. 'pdf' oder 'docx'.")
    return value


def field_names(values: list[str] | None) -> list[str]:
    result = []
    for value in values or []:
        if not FIELD_NAME_RE.match(value):
            raise InvalidInput(f"Ungültiger Feldname: {value[:64]!r}")
        result.append(value)
    return result


def cursor(value: str | None) -> str | None:
    if value is None or value == "":
        return None
    if not CURSOR_RE.match(value):
        raise InvalidInput("Ungültiger cursor.")
    return value


def search_query(value: str) -> str:
    cleaned = "".join(
        ch for ch in (value or "") if unicodedata.category(ch)[0] != "C"
    ).strip()
    if not cleaned:
        raise InvalidInput("query darf nicht leer sein.")
    if len(cleaned) > MAX_QUERY_LENGTH:
        raise InvalidInput(f"query ist zu lang (max. {MAX_QUERY_LENGTH} Zeichen).")
    return cleaned


def iso_date(value: date | None) -> str | None:
    return value.isoformat() if value else None


def seg(value: str) -> str:
    """URL-encode one validated path segment."""
    return quote(value, safe=",!")


def skiptoken_from_next_link(next_link: str | None) -> str | None:
    """Return only the opaque paging token, never the URL itself (no SSRF via cursors)."""
    if not next_link:
        return None
    query = parse_qs(urlparse(next_link).query)
    for key in ("$skiptoken", "$skipToken", "skiptoken"):
        if key in query and query[key]:
            token = query[key][0]
            return token if CURSOR_RE.match(token) else None
    return None
