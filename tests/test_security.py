"""Input validation, audit log, rate limit, app-only zone guard, safe errors."""

from __future__ import annotations

import json
import logging

import pytest

from conftest import (
    COMPANY_SITE,
    DRIVE_A,
    DRIVE_B,
    DRIVE_C,
    OID_A,
    OTHER_SITE,
    make_settings,
    make_token,
    tool_error,
    tool_payload,
)
from sharepoint_mcp import validation as v
from sharepoint_mcp.audit import AUDIT_LOGGER_NAME
from sharepoint_mcp.errors import AccessDenied, InvalidInput


@pytest.mark.parametrize("bad", [
    "../../users", "b!abc/../../me", "b!" + "A" * 30 + "?x=1", "https://evil", "", "me/drive",
])
def test_drive_id_regex(bad):
    with pytest.raises(InvalidInput):
        v.drive_id(bad)


@pytest.mark.parametrize("bad", ["x/../y", "a b", "01ABC?$expand", "a" * 201])
def test_item_id_regex(bad):
    with pytest.raises(InvalidInput):
        v.item_id(bad)


def test_site_id_must_belong_to_tenant():
    assert v.site_id(COMPANY_SITE, hostname="contoso.sharepoint.com") == COMPANY_SITE
    with pytest.raises(InvalidInput):
        v.site_id(COMPANY_SITE.replace("contoso", "fabrikam"), hostname="contoso.sharepoint.com")


def test_cursor_from_next_link_is_only_the_token():
    link = "https://graph.microsoft.com/v1.0/drives/x/root/children?$top=5&$skiptoken=UGFnZWQ9VFJVRQ"
    assert v.skiptoken_from_next_link(link) == "UGFnZWQ9VFJVRQ"
    assert v.skiptoken_from_next_link(None) is None


def test_schema_rejects_bad_ids_before_any_graph_call(harness):
    result = harness.call("get_file_content", make_token(), drive_id="../me", item_id="1")
    assert result["isError"]
    assert harness.graph.calls == []


def test_settings_reject_client_secret_free_misconfig():
    with pytest.raises(ValueError):
        make_settings(enable_write_tools=True)
    with pytest.raises(ValueError):
        make_settings(company_site_ids="fabrikam.sharepoint.com,4444,5555")
    with pytest.raises(ValueError):
        make_settings(graph_base_url="https://evil.example.com/v1.0")


def test_audit_log_has_metadata_but_no_content_or_tokens(harness, caplog):
    logger = logging.getLogger(AUDIT_LOGGER_NAME)
    logger.addHandler(caplog.handler)
    try:
        token = make_token(OID_A)
        harness.call("search", token, query="Gehaltsnotiz Müller", scope="all")
        harness.call("get_file_content", token, drive_id=DRIVE_A, item_id="A1")
        harness.call("get_file_content", token, drive_id=DRIVE_C, item_id="C2")
    finally:
        logger.removeHandler(caplog.handler)
    entries = [json.loads(r.getMessage()) for r in caplog.records]
    tool_entries = [e for e in entries if e["event"] == "tool_call"]
    search, read, blocked = tool_entries
    assert search["tool"] == "search" and search["status"] == "ok"
    assert search["oid"] == OID_A and search["upn"].endswith("@contoso.com")
    assert search["scope"] == "all" and search["result_count"] >= 1
    assert search["query_length"] == len("Gehaltsnotiz Müller") and len(search["query_hash"]) == 32
    assert read["item_ids"] == ["A1"] and read["result_bytes"] > 0 and read["duration_ms"] >= 0
    assert blocked["status"] == "blocked"
    raw = "\n".join(r.getMessage() for r in caplog.records)
    for forbidden in ("Gehaltsnotiz", "Müller", token, "graph-token-", "Fusionsplan"):
        assert forbidden not in raw


def test_rate_limit_per_user(harness_factory):
    h = harness_factory(rate_limit_per_minute=3)
    token = make_token(OID_A)
    for _ in range(3):
        tool_payload(h.call("list_sites", token, scope="company"))
    assert "Zu viele Anfragen" in tool_error(h.call("list_sites", token, scope="company"))
    # Another user is not affected.
    from conftest import OID_B

    tool_payload(h.call("list_sites", make_token(OID_B), scope="company"))


def test_unexpected_errors_are_opaque(harness, monkeypatch):
    async def boom(*_a, **_k):
        raise RuntimeError("secret internal detail /etc/passwd")

    monkeypatch.setattr(harness.client.app.runtime.service, "list_sites", boom)
    message = tool_error(harness.call("list_sites", make_token(), scope="company"))
    assert "Interner Fehler" in message and "secret" not in message and "Traceback" not in message


def test_company_scope_rejects_foreign_site(harness):
    message = tool_error(harness.call(
        "search", make_token(), query="x", scope="company", site_id=OTHER_SITE,
    ))
    assert "Unternehmens-Sites" in message


# --- app-only for company sites -------------------------------------------------


def test_app_only_requires_company_sites():
    with pytest.raises(ValueError):
        make_settings(enable_app_only_company=True, company_site_ids="")


def test_app_only_is_used_only_for_company_zone(harness_factory):
    h = harness_factory(enable_app_only_company=True)
    token = make_token(OID_A)
    company = tool_payload(h.call("get_file_content", token, drive_id=DRIVE_C, item_id="C1"))
    assert "Urlaub" in company["content"]
    personal = tool_payload(h.call("get_file_content", token, drive_id=DRIVE_A, item_id="A1"))
    assert "Gehaltsnotiz" in personal["content"]
    # Every call carrying the app-only token targeted the company site or drive.
    app_calls = [
        c.request.url.path for c in h.router.calls
        if c.request.headers.get("authorization") == "Bearer graph-app-only-token"
    ]
    assert app_calls
    assert all(
        p.startswith((f"/v1.0/sites/{COMPANY_SITE}", f"/v1.0/drives/{DRIVE_C}")) for p in app_calls
    ), app_calls
    # Personal drives never see the app-only token.
    personal_calls = [
        c for c in h.router.calls if DRIVE_A in c.request.url.path or "/me/" in c.request.url.path
    ]
    assert all(c.request.headers["authorization"] == f"Bearer graph-token-{OID_A}" for c in personal_calls)


async def test_app_only_guard_blocks_non_allowlisted_paths():
    from sharepoint_mcp.zones import AppOnlyGraph, CompanySites

    class Recorder:
        async def get_json(self, path, token, params=None):
            raise AssertionError(f"must not be called: {path}")

    company = CompanySites([COMPANY_SITE])
    company._drives = {DRIVE_C: COMPANY_SITE}
    guard = AppOnlyGraph(Recorder(), company)  # type: ignore[arg-type]
    for path in (
        "/me/drive", "/users/x/drive", "/search/query", f"/sites/{OTHER_SITE}",
        f"/drives/{DRIVE_B}/items/1", f"/sites/{COMPANY_SITE}/../{OTHER_SITE}", "/sites",
    ):
        with pytest.raises(AccessDenied):
            await guard.get_json(path, "t")


def test_outbound_hosts_allowlist():
    settings = make_settings()
    assert settings.allowed_outbound_hosts == {
        "graph.microsoft.com", "contoso.sharepoint.com", "contoso-my.sharepoint.com",
        "login.microsoftonline.com",
    }


def test_search_stays_delegated_even_with_app_only(harness_factory):
    h = harness_factory(enable_app_only_company=True)
    payload = tool_payload(h.call("search", make_token(OID_A), query="hand", scope="all"))
    zones = {r["source"]["title"]: r["zone"] for r in payload["results"]}
    assert zones["handbuch.md"] == "company" and zones["a-privat.txt"] == "personal"
    search_calls = [c for c in h.router.calls if c.request.url.path.endswith("/search/query")]
    assert search_calls
    for call in search_calls:
        assert call.request.headers["authorization"] == f"Bearer graph-token-{OID_A}"
