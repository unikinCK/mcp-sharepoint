"""Two test users: A never sees B's files; both see the company sites."""

from __future__ import annotations

from conftest import (
    COMPANY_SITE,
    DRIVE_A,
    DRIVE_B,
    DRIVE_C,
    OID_A,
    OID_B,
    make_token,
    tool_error,
    tool_payload,
)


def titles(payload):
    return {r["source"]["title"] for r in payload["results"]}


def test_search_is_trimmed_per_user(harness):
    a = tool_payload(harness.call("search", make_token(OID_A), query="privat", scope="all"))
    b = tool_payload(harness.call("search", make_token(OID_B), query="privat", scope="all"))
    assert "a-privat.txt" in titles(a) and "b-privat.txt" not in titles(a)
    assert "b-privat.txt" in titles(b) and "a-privat.txt" not in titles(b)
    # Company knowledge is visible to both.
    assert "handbuch.md" in titles(a) and "handbuch.md" in titles(b)


def test_scope_filters_zones(harness):
    company = tool_payload(harness.call("search", make_token(OID_A), query="x", scope="company"))
    personal = tool_payload(harness.call("search", make_token(OID_A), query="x", scope="personal"))
    assert titles(company) == {"handbuch.md", "geheim.txt"}
    assert all(r["zone"] == "company" for r in company["results"])
    assert titles(personal) == {"a-privat.txt"}
    assert all(r["zone"] == "personal" for r in personal["results"])


def test_search_results_carry_citations(harness):
    payload = tool_payload(harness.call("search", make_token(OID_A), query="hand", scope="company"))
    source = next(r["source"] for r in payload["results"] if r["source"]["title"] == "handbuch.md")
    assert source == {
        "title": "handbuch.md",
        "webUrl": "https://contoso.sharepoint.com/files/handbuch.md",
        "driveId": DRIVE_C,
        "itemId": "C1",
        "siteId": COMPANY_SITE,
        "lastModified": "2026-09-01T10:00:00Z",
        "author": "Autor Firma",
        "lastModifiedBy": "Editor",
    }
    # Highlight markup is stripped from snippets.
    assert "<c0>" not in payload["results"][0]["snippet"]


def test_company_scope_kql_restricts_to_allowlisted_sites(harness):
    harness.call("search", make_token(OID_A), query="urlaub", scope="company")
    search_calls = [c for c in harness.router.calls if c.request.url.path.endswith("/search/query")]
    body = search_calls[-1].request.content.decode()
    assert 'path:\\"https://contoso.sharepoint.com/sites/handbuch\\"' in body


def test_user_a_cannot_read_user_b_file(harness):
    result = harness.call("get_file_content", make_token(OID_A), drive_id=DRIVE_B, item_id="B1")
    assert "nicht gefunden oder keine Berechtigung" in tool_error(result)
    result = harness.call("get_file_metadata", make_token(OID_A), drive_id=DRIVE_B, item_id="B1")
    assert "nicht gefunden" in tool_error(result)


def test_each_user_reads_own_onedrive_and_company_file(harness):
    own = tool_payload(harness.call("get_file_content", make_token(OID_A), drive_id=DRIVE_A, item_id="A1"))
    assert "Gehaltsnotiz von A" in own["content"]
    assert own["zone"] == "personal"
    for oid in (OID_A, OID_B):
        company = tool_payload(
            harness.call("get_file_content", make_token(oid), drive_id=DRIVE_C, item_id="C1")
        )
        assert "Urlaub beantragen" in company["content"]
        assert company["zone"] == "company"


def test_list_items_me_drive_is_per_user(harness):
    a = tool_payload(harness.call("list_items", make_token(OID_A), drive_id="me"))
    b = tool_payload(harness.call("list_items", make_token(OID_B), drive_id="me"))
    assert [i["source"]["title"] for i in a["items"]] == ["a-privat.txt"]
    assert [i["source"]["title"] for i in b["items"]] == ["b-privat.txt"]


def test_incoming_token_is_never_sent_to_graph(harness):
    token_a = make_token(OID_A)
    harness.call("search", token_a, query="x")
    harness.call("get_file_content", token_a, drive_id=DRIVE_A, item_id="A1")
    assert harness.graph.seen_tokens
    assert token_a not in harness.graph.seen_tokens
    assert set(harness.graph.seen_tokens) == {f"graph-token-{OID_A}"}
    # The MCP token is used only as OBO assertion.
    assert harness.msal.assertions == [token_a]


def test_list_sites_personal_contains_onedrive(harness):
    payload = tool_payload(harness.call("list_sites", make_token(OID_A), scope="personal"))
    assert payload["sites"][0]["kind"] == "onedrive"
    assert payload["sites"][0]["driveId"] == "me"
