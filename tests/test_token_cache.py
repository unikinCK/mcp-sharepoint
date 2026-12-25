"""OBO token cache: encrypted, per user, never shared, TTL below token lifetime."""

from __future__ import annotations

import base64
import os
import time

import fakeredis
import pytest

from conftest import OID_A, OID_B, TENANT, make_token, tool_error, tool_payload
from sharepoint_mcp.token_cache import CachedToken, EncryptedTokenCache, cache_key

SCOPES = ["https://graph.microsoft.com/Sites.Read.All", "https://graph.microsoft.com/Files.Read.All"]


@pytest.fixture
def cache():
    return EncryptedTokenCache(fakeredis.FakeAsyncRedis(), [os.urandom(32)])


def test_cache_key_depends_on_tid_oid_and_scopes():
    base = cache_key(TENANT, OID_A, SCOPES)
    assert base != cache_key(TENANT, OID_B, SCOPES)
    assert base != cache_key("other-tenant", OID_A, SCOPES)
    assert base != cache_key(TENANT, OID_A, SCOPES[:1])
    assert base == cache_key(TENANT.upper(), OID_A, list(reversed(SCOPES)))
    assert OID_A not in base


async def test_entry_of_user_a_is_not_readable_as_user_b(cache):
    key_a = cache_key(TENANT, OID_A, SCOPES)
    key_b = cache_key(TENANT, OID_B, SCOPES)
    await cache.set(key_a, CachedToken("secret-graph-token-a", int(time.time()) + 3600), 600)
    assert (await cache.get(key_a)).access_token == "secret-graph-token-a"
    assert await cache.get(key_b) is None


async def test_copied_ciphertext_does_not_decrypt_under_other_key(cache):
    key_a = cache_key(TENANT, OID_A, SCOPES)
    key_b = cache_key(TENANT, OID_B, SCOPES)
    await cache.set(key_a, CachedToken("secret-graph-token-a", int(time.time()) + 3600), 600)
    raw = await cache._redis.get(key_a)
    assert b"secret-graph-token-a" not in raw  # encrypted at rest
    await cache._redis.set(key_b, raw)
    assert await cache.get(key_b) is None  # AES-GCM AAD binds the entry to its key


async def test_key_rotation_reads_old_entries():
    redis = fakeredis.FakeAsyncRedis()
    old_key, new_key = os.urandom(32), os.urandom(32)
    key = cache_key(TENANT, OID_A, SCOPES)
    await EncryptedTokenCache(redis, [old_key]).set(key, CachedToken("t", int(time.time()) + 60), 60)
    rotated = EncryptedTokenCache(redis, [new_key, old_key])
    assert (await rotated.get(key)).access_token == "t"
    assert await EncryptedTokenCache(redis, [new_key]).get(key) is None


def test_obo_result_is_cached_per_user_with_short_ttl(harness):
    token_a = make_token(OID_A)
    harness.call("list_sites", token_a, scope="personal")
    harness.call("list_sites", token_a, scope="personal")
    assert harness.msal.obo_calls == 1  # second call hit the cache

    harness.call("list_sites", make_token(OID_B), scope="personal")
    assert harness.msal.obo_calls == 2  # user B never gets A's entry

    async def ttl():
        return await harness.redis.ttl(cache_key(TENANT, OID_A, harness.settings.graph_scopes))

    remaining = harness.client.portal.call(ttl)
    assert 0 < remaining <= harness.settings.token_cache_max_ttl_seconds <= 900


def test_reauth_errors_become_friendly_tool_errors(harness):
    for error in (
        {"error": "interaction_required", "error_codes": [50076], "claims": '{"access_token":{}}'},
        {"error": "invalid_grant", "error_codes": [50173]},
        {"error": "invalid_grant", "suberror": "basic_action", "error_codes": [53003]},
    ):
        harness.msal.next_error = error
        message = tool_error(harness.call("list_sites", make_token(OID_A), scope="personal"))
        assert "Bitte neu anmelden" in message
        assert "AADSTS" not in message and "error_codes" not in message


def test_missing_admin_consent_is_explained(harness):
    harness.msal.next_error = {"error": "invalid_grant", "error_codes": [65001]}
    message = tool_error(harness.call("list_sites", make_token(OID_A), scope="personal"))
    assert "Admin-Consent" in message


def test_graph_claims_challenge_invalidates_cache(harness):
    import httpx

    token_a = make_token(OID_A)
    harness.call("list_sites", token_a, scope="personal")
    harness.graph.overrides["/me/followedSites"] = httpx.Response(
        401,
        headers={"WWW-Authenticate": 'Bearer error="insufficient_claims", claims="e30="'},
        json={"error": {"code": "InvalidAuthenticationToken"}},
    )
    message = tool_error(harness.call("list_sites", token_a, scope="personal"))
    assert "Bitte neu anmelden" in message
    harness.graph.overrides.clear()
    tool_payload(harness.call("list_sites", token_a, scope="personal"))
    assert harness.msal.obo_calls == 2  # cache entry was dropped after the challenge


def test_key_material_is_base64_32_bytes():
    from conftest import make_settings

    with pytest.raises(ValueError):
        make_settings(token_cache_encryption_key=base64.b64encode(b"short").decode()).token_cache_keys()
