"""Token validation: every invalid token is rejected with 401 and no reason."""

from __future__ import annotations

import time

import jwt
import pytest

from conftest import (
    CLIENT_ID,
    FOREIGN_TENANT,
    OID_A,
    OTHER_PRIVATE_KEY,
    TENANT,
    make_token,
    tool_payload,
)

NOW = int(time.time())

INVALID_TOKENS = {
    "wrong_audience": lambda: make_token(aud="api://some-other-api"),
    "graph_token": lambda: make_token(aud="https://graph.microsoft.com", headers={"nonce": "abc"}),
    "graph_audience_without_nonce": lambda: make_token(aud="00000003-0000-0000-c000-000000000000"),
    "expired": lambda: make_token(exp=NOW - 600, iat=NOW - 4000, nbf=NOW - 4000),
    "not_yet_valid": lambda: make_token(nbf=NOW + 600),
    "foreign_tenant": lambda: make_token(
        tid=FOREIGN_TENANT, iss=f"https://login.microsoftonline.com/{FOREIGN_TENANT}/v2.0"
    ),
    "issuer_tenant_mismatch": lambda: make_token(
        iss=f"https://login.microsoftonline.com/{FOREIGN_TENANT}/v2.0"
    ),
    "missing_scope": lambda: make_token(scp="User.Read"),
    "no_scp_claim": lambda: make_token(scp=None),
    "app_only_token": lambda: make_token(scp=None, roles=["Mcp.Tools.Read"], idtyp="app"),
    "foreign_client_app": lambda: make_token(azp="12345678-1234-1234-1234-123456789012"),
    "wrong_signature": lambda: make_token(key=OTHER_PRIVATE_KEY),
    "unknown_kid": lambda: make_token(headers={"kid": "rotated-away"}),
    "hs256_confusion": lambda: jwt.encode(
        {"aud": CLIENT_ID, "tid": TENANT, "oid": OID_A, "scp": "Mcp.Tools.Read",
         "iss": f"https://login.microsoftonline.com/{TENANT}/v2.0",
         "exp": NOW + 600, "nbf": NOW, "iat": NOW},
        "secret", algorithm="HS256", headers={"kid": "test-key-1"},
    ),
    "garbage": lambda: "not-a-jwt",
}


@pytest.mark.parametrize("case", sorted(INVALID_TOKENS))
def test_invalid_tokens_are_rejected_with_401(harness, case):
    token = INVALID_TOKENS[case]()
    for method in ("tools/call", "tools/list", "initialize"):
        response = harness.rpc(method, {"name": "search", "arguments": {"query": "x"}}, token=token)
        assert response.status_code == 401, (case, method, response.text)
        challenge = response.headers["www-authenticate"]
        assert challenge.startswith("Bearer ")
        assert 'error="invalid_token"' in challenge
        assert "resource_metadata=" in challenge
        # No reason is disclosed, neither in header nor body.
        assert response.json() == {"error": "unauthorized"}
        assert "expired" not in challenge and "audience" not in challenge
    assert harness.msal.obo_calls == 0


def test_missing_token_on_tools_call_is_401(harness):
    response = harness.rpc("tools/call", {"name": "search", "arguments": {"query": "x"}})
    assert response.status_code == 401
    assert 'error="invalid_token"' not in response.headers["www-authenticate"]


def test_non_bearer_scheme_is_401(harness):
    response = harness.rpc("tools/list", headers={"Authorization": "Basic dXNlcjpwdw=="})
    assert response.status_code == 401


def test_initialize_and_tools_list_work_without_user(harness):
    init = harness.rpc("initialize", {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "1"},
    })
    assert init.status_code == 200
    assert init.json()["result"]["serverInfo"]["name"] == "SharePoint"

    listed = harness.rpc("tools/list")
    assert listed.status_code == 200
    tools = {t["name"]: t for t in listed.json()["result"]["tools"]}
    assert set(tools) == {
        "search", "list_sites", "list_items", "get_file_content",
        "get_file_metadata", "get_list_items",
    }
    for tool in tools.values():
        assert tool["annotations"]["readOnlyHint"] is True
        assert tool["annotations"]["destructiveHint"] is False
        assert tool["description"]
    search_schema = tools["search"]["inputSchema"]["properties"]
    assert search_schema["scope"]["enum"] == ["personal", "company", "all"]
    assert search_schema["top"]["maximum"] == 25
    # No data access and no token exchange happened.
    assert harness.msal.obo_calls == 0
    assert harness.graph.calls == []


def test_batch_with_tools_call_requires_token(harness):
    response = harness.client.post(
        "/mcp",
        headers={"Accept": "application/json, text/event-stream", "Content-Type": "application/json"},
        json=[
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "search"}},
        ],
    )
    assert response.status_code == 401


def test_valid_token_reaches_tool(harness):
    result = harness.call("list_sites", make_token(), scope="company")
    payload = tool_payload(result)
    assert payload["sites"][0]["zone"] == "company"


def test_v1_token_with_app_id_uri_audience_is_accepted(harness):
    token = make_token(
        aud=f"api://{CLIENT_ID}", iss=f"https://sts.windows.net/{TENANT}/", ver="1.0",
        azp=None, appid="33333333-3333-3333-3333-333333333333",
    )
    tool_payload(harness.call("list_sites", token, scope="company"))


def test_v1_tokens_can_be_disabled(harness_factory):
    h = harness_factory(accept_v1_tokens=False)
    token = make_token(aud=f"api://{CLIENT_ID}", iss=f"https://sts.windows.net/{TENANT}/")
    assert h.rpc("tools/list", token=token).status_code == 401


def test_required_app_role(harness_factory):
    h = harness_factory(required_app_role="SharePoint.User")
    assert h.rpc("tools/list", token=make_token()).status_code == 401
    assert h.rpc("tools/list", token=make_token(roles=["SharePoint.User"])).status_code == 200


def test_protected_resource_metadata(harness):
    for path in ("/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"):
        response = harness.client.get(path)
        assert response.status_code == 200
        body = response.json()
        assert body["resource"] == "http://testserver/mcp"
        assert body["authorization_servers"] == [f"https://login.microsoftonline.com/{TENANT}/v2.0"]
        assert body["scopes_supported"] == [f"api://{CLIENT_ID}/Mcp.Tools.Read"]
        assert body["bearer_methods_supported"] == ["header"]


def test_health_endpoints(harness):
    assert harness.client.get("/healthz").json() == {"status": "ok"}
    ready = harness.client.get("/readyz")
    assert ready.status_code == 200
    assert ready.json()["redis"] == "ok" and ready.json()["jwks"] == "ok"


def test_unknown_kid_refresh_is_rate_limited(harness):
    for _ in range(5):
        harness.rpc("tools/list", token=make_token(headers={"kid": "random"}))
    jwks_calls = [c for c in harness.router.calls if "discovery" in str(c.request.url)]
    assert len(jwks_calls) <= 2
