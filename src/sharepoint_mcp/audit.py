"""Structured audit log (one JSON object per line) for the SIEM.

Never logged: document contents, snippets, tokens, headers, raw queries.
The search query is only logged as a keyed hash plus its length.
"""

from __future__ import annotations

import contextvars
import hashlib
import hmac
import json
import logging
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

AUDIT_LOGGER_NAME = "sharepoint_mcp.audit"
MAX_LOGGED_ITEM_IDS = 50

audit_logger = logging.getLogger(AUDIT_LOGGER_NAME)

_hash_key: bytes = b""
_upn_mode = "plain"
_oid_mode = "plain"


def configure_audit(hash_key: str, upn_mode: str = "plain", oid_mode: str = "plain") -> None:
    global _hash_key, _upn_mode, _oid_mode
    if not hash_key:
        raise ValueError("audit hash key is required")
    if upn_mode not in ("plain", "hash", "omit"):
        raise ValueError("audit upn mode must be plain, hash or omit")
    if oid_mode not in ("plain", "hash"):
        raise ValueError("audit oid mode must be plain or hash")
    _hash_key = hash_key.encode()
    _upn_mode = upn_mode
    _oid_mode = oid_mode
    if not audit_logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(logging.Formatter("%(message)s"))
        audit_logger.addHandler(handler)
    audit_logger.setLevel(logging.INFO)
    audit_logger.propagate = False


def _keyed(domain: str, value: str) -> str:
    # Domain-separated, so hashes of different fields cannot be matched.
    return hmac.new(_hash_key, f"{domain}:{value}".encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def _render_upn(upn: str) -> str | None:
    if _upn_mode == "omit" or not upn:
        return None if _upn_mode == "omit" else upn
    if _upn_mode == "hash":
        return "h:" + _keyed("upn", upn.casefold())
    return upn


def _render_oid(oid: str) -> str:
    if _oid_mode == "hash" and oid:
        return "h:" + _keyed("oid", oid.lower())
    return oid


def hash_query(query: str) -> str:
    """Keyed hash: equal queries correlate, but short queries are not guessable
    from the log without the key."""
    return _keyed("query", query)


@dataclass
class AuditRecord:
    tool: str
    oid: str = ""
    upn: str = ""
    tid: str = ""
    scope: str | None = None
    item_ids: list[str] = field(default_factory=list)
    result_count: int | None = None
    result_bytes: int | None = None
    query_hash: str | None = None
    query_length: int | None = None
    correlation_id: str = ""
    outcome: str | None = None
    drive_id: str | None = None
    site_id: str | None = None
    list_id: str | None = None
    app_only: bool = False
    started: float = field(default_factory=time.perf_counter)

    def add_items(self, *item_ids: str | None) -> None:
        for item_id in item_ids:
            if item_id and len(self.item_ids) < MAX_LOGGED_ITEM_IDS and item_id not in self.item_ids:
                self.item_ids.append(item_id)

    def set_query(self, query: str) -> None:
        self.query_hash = hash_query(query)
        self.query_length = len(query)

    def emit(self, status: str) -> None:
        marker = current_call.get()
        if marker is not None:
            marker.emitted = True
        if status == "ok" and self.outcome:
            status = self.outcome
        entry: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "event": "tool_call",
            "tool": self.tool,
            "status": status,
            "duration_ms": round((time.perf_counter() - self.started) * 1000, 1),
            "tid": self.tid,
            "oid": _render_oid(self.oid),
            "upn": _render_upn(self.upn),
            "scope": self.scope,
            "item_ids": self.item_ids,
            "drive_id": self.drive_id,
            "site_id": self.site_id,
            "list_id": self.list_id,
            "app_only": self.app_only,
            "result_count": self.result_count,
            "result_bytes": self.result_bytes,
            "query_hash": self.query_hash,
            "query_length": self.query_length,
            "correlation_id": self.correlation_id,
        }
        audit_logger.info(json.dumps(entry, ensure_ascii=False, separators=(",", ":")))


class CallMarker:
    """Set per tools/call request; tells the outer handler whether the tool
    wrapper already wrote an audit entry (calls rejected by the SDK before
    reaching the tool would otherwise leave no trace)."""

    __slots__ = ("emitted",)

    def __init__(self) -> None:
        self.emitted = False


current_call: contextvars.ContextVar[CallMarker | None] = contextvars.ContextVar(
    "current_call", default=None
)

current_audit: contextvars.ContextVar[AuditRecord | None] = contextvars.ContextVar(
    "current_audit", default=None
)


def audit() -> AuditRecord | None:
    return current_audit.get()


def audit_auth_failure(reason: str) -> None:
    audit_logger.info(json.dumps({
        "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "event": "auth_rejected",
        "reason": reason,
    }, separators=(",", ":")))
