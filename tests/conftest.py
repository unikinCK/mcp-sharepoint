from __future__ import annotations

import base64
import json
import os
import time
from dataclasses import dataclass, field
from typing import Any

import fakeredis
import httpx
import jwt
import pytest
import respx
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from starlette.testclient import TestClient

from sharepoint_mcp.config import Settings
from sharepoint_mcp.server import create_app

TENANT = "11111111-1111-1111-1111-111111111111"
FOREIGN_TENANT = "99999999-9999-9999-9999-999999999999"
CLIENT_ID = "22222222-2222-2222-2222-222222222222"
LIBRECHAT_APP = "33333333-3333-3333-3333-333333333333"
OID_A = "aaaaaaaa-0000-0000-0000-00000000000a"
OID_B = "bbbbbbbb-0000-0000-0000-00000000000b"
HOST = "contoso.sharepoint.com"
COMPANY_SITE = f"{HOST},44444444-4444-4444-4444-444444444444,55555555-5555-5555-5555-555555555555"
OTHER_SITE = f"{HOST},66666666-6666-6666-6666-666666666666,77777777-7777-7777-7777-777777777777"
DRIVE_A = "b!" + "A" * 30
DRIVE_B = "b!" + "B" * 30
DRIVE_C = "b!" + "C" * 30
DOCS_LIST = "0d0c0000-0000-4000-8000-00000000d0c5"  # document library of DRIVE_C
JWKS_URL = f"https://login.microsoftonline.com/{TENANT}/discovery/v2.0/keys"
GRAPH = "https://graph.microsoft.com/v1.0"
KID = "test-key-1"

PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def write_test_certificate(path: str) -> str:
    """Self-signed certificate + key (PEM), as the service expects in CERT_PATH."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "mcp-test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=2))
            .sign(key, hashes.SHA256()))
    with open(path, "wb") as handle:
        handle.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
        handle.write(cert.public_bytes(serialization.Encoding.PEM))
    return path


TEST_CERT_PATH = write_test_certificate(
    os.path.join(__import__("tempfile").mkdtemp(prefix="mcp-test-"), "cert.pem")
)


def jwks_document() -> dict[str, Any]:
    jwk = json.loads(RSAAlgorithm.to_jwk(PRIVATE_KEY.public_key()))
    jwk.update({"kid": KID, "use": "sig", "alg": "RS256"})
    return {"keys": [jwk]}


def make_token(
    oid: str = OID_A,
    *,
    key: Any = None,
    headers: dict[str, Any] | None = None,
    **claims: Any,
) -> str:
    now = int(time.time())
    payload: dict[str, Any] = {
        "aud": CLIENT_ID,
        "iss": f"https://login.microsoftonline.com/{TENANT}/v2.0",
        "tid": TENANT,
        "oid": oid,
        "sub": oid,
        "azp": LIBRECHAT_APP,
        "scp": "Mcp.Tools.Read",
        "preferred_username": f"user-{oid[:4]}@contoso.com",
        "ver": "2.0",
        "iat": now,
        "nbf": now,
        "exp": now + 3600,
    }
    payload.update(claims)
    payload = {k: v for k, v in payload.items() if v is not None}
    return jwt.encode(
        payload, key or PRIVATE_KEY, algorithm="RS256",
        headers={"kid": KID, **(headers or {})},
    )


class FakeMsal:
    """Stands in for MSAL: OBO returns a Graph token bound to the user's oid."""

    def __init__(self) -> None:
        self.obo_calls = 0
        self.assertions: list[str] = []
        self.next_error: dict[str, Any] | None = None
        self.next_exception: Exception | None = None

    def acquire_token_on_behalf_of(self, user_assertion: str, scopes: list[str], **_: Any) -> dict:
        self.obo_calls += 1
        self.assertions.append(user_assertion)
        if self.next_exception is not None:
            raise self.next_exception
        if self.next_error is not None:
            return self.next_error
        oid = jwt.decode(user_assertion, options={"verify_signature": False})["oid"]
        return {"access_token": f"graph-token-{oid}", "expires_in": 3600, "token_type": "Bearer"}

    def acquire_token_for_client(self, scopes: list[str], **_: Any) -> dict:
        return {"access_token": "graph-app-only-token", "expires_in": 3600}


def make_settings(**overrides: Any) -> Settings:
    values: dict[str, Any] = dict(
        tenant_id=TENANT,
        client_id=CLIENT_ID,
        allowed_client_app_ids=LIBRECHAT_APP,
        company_site_ids=COMPANY_SITE,
        redis_url="redis://unused:6379/0",
        token_cache_encryption_key=base64.b64encode(os.urandom(32)).decode(),
        cert_path=TEST_CERT_PATH,
        audit_hash_key="test-audit-key-0123456789abcdef0123456789",
        blocked_sensitivity_labels="Streng vertraulich",
        max_content_chars=1_000,
        mcp_allowed_hosts="testserver,localhost",
        metrics_port=0,
    )
    values.update(overrides)
    return Settings(**values)


@dataclass
class FakeFile:
    drive: str
    item_id: str
    name: str
    content: bytes
    owner: str | None  # None = company file readable by everybody
    label: str | None = None
    label_id: str | None = None

    def visible_to(self, oid: str) -> bool:
        return self.owner is None or self.owner == oid

    def resource(self) -> dict[str, Any]:
        site = COMPANY_SITE if self.owner is None else f"{HOST},personal,{self.owner}"
        return {
            "@odata.type": "#microsoft.graph.driveItem",
            "id": self.item_id,
            "name": self.name,
            "size": len(self.content),
            "webUrl": f"https://{HOST}/files/{self.name}",
            "file": {"mimeType": "application/octet-stream"},
            "lastModifiedDateTime": "2026-09-01T10:00:00Z",
            "createdBy": {"user": {"displayName": "Autor " + (self.owner or "Firma")}},
            "lastModifiedBy": {"user": {"displayName": "Editor"}},
            "parentReference": {"driveId": self.drive, "siteId": site},
        }


@dataclass
class FakeGraph:
    """Minimal Graph that trims results by the user behind the Graph token."""

    files: list[FakeFile] = field(default_factory=list)
    seen_tokens: list[str] = field(default_factory=list)
    calls: list[str] = field(default_factory=list)
    overrides: dict[str, httpx.Response] = field(default_factory=dict)
    # list id -> {"hidden": bool, "template": str, "items": [...]} on the company site
    lists: dict[str, dict[str, Any]] = field(default_factory=dict)

    def _user(self, request: httpx.Request) -> str | None:
        auth = request.headers.get("authorization", "")
        token = auth.removeprefix("Bearer ")
        self.seen_tokens.append(token)
        if token == "graph-app-only-token":
            return "app"
        if token.startswith("graph-token-"):
            return token.removeprefix("graph-token-")
        return None

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix("/v1.0")
        self.calls.append(f"{request.method} {path}")
        user = self._user(request)
        if path in self.overrides:
            return self.overrides[path]
        if user is None:
            return httpx.Response(401, json={"error": {"code": "InvalidAuthenticationToken"}})

        if path == f"/sites/{COMPANY_SITE}":
            return httpx.Response(200, json={
                "id": COMPANY_SITE, "displayName": "Handbuch", "webUrl": f"https://{HOST}/sites/handbuch",
            })
        if path == f"/sites/{COMPANY_SITE}/lists":
            entries = [{"id": DOCS_LIST, "displayName": "Dokumente",
                        "list": {"hidden": False, "template": "documentLibrary"}}]
            entries += [{"id": lid, "displayName": lid,
                         "list": {"hidden": spec.get("hidden", False),
                                  "template": spec.get("template", "genericList")}}
                        for lid, spec in self.lists.items()]
            return httpx.Response(200, json={"value": entries})
        if path == f"/sites/{COMPANY_SITE}/lists/{DOCS_LIST}/drive":
            return httpx.Response(200, json={"id": DRIVE_C})
        if path.startswith(f"/sites/{COMPANY_SITE}/lists/"):
            parts = path.removeprefix(f"/sites/{COMPANY_SITE}/lists/").split("/")
            spec = self.lists.get(parts[0])
            if spec is None:
                return httpx.Response(404, json={"error": {"code": "itemNotFound"}})
            if len(parts) == 1:
                return httpx.Response(200, json={
                    "id": parts[0], "list": {"hidden": spec.get("hidden", False),
                                              "template": spec.get("template", "genericList")},
                })
            if parts[1:] == ["items"]:
                return httpx.Response(200, json={"value": spec.get("items", [])})
            if parts[1:] == ["drive"] and spec.get("drive"):
                return httpx.Response(200, json={"id": spec["drive"]})
        if path == f"/sites/{COMPANY_SITE}/drives":
            return httpx.Response(200, json={"value": [{"id": DRIVE_C}]})
        if path == "/me/followedSites":
            return httpx.Response(200, json={"value": []})
        if path == "/me/drive":
            return httpx.Response(200, json={"id": self._drive_of(user), "webUrl": f"https://contoso-my.sharepoint.com/{user}"})
        if path == "/me/drive/root/children":
            items = [f.resource() for f in self.files if f.owner == user]
            return httpx.Response(200, json={"value": items})
        if path == "/search/query":
            hits = [
                {"summary": f"Treffer <c0>{f.name}</c0>", "resource": f.resource()}
                for f in self.files if f.visible_to(user)
            ]
            return httpx.Response(200, json={"value": [{"hitsContainers": [{"hits": hits}]}]})
        for f in self.files:
            prefixes = [f"/drives/{f.drive}/items/{f.item_id}"]
            if f.owner == user:
                prefixes.append(f"/me/drive/items/{f.item_id}")
            for prefix in prefixes:
                if not path.startswith(prefix):
                    continue
                if not (f.visible_to(user) or (user == "app" and f.owner is None)):
                    return httpx.Response(404, json={"error": {"code": "itemNotFound"}})
                rest = path.removeprefix(prefix)
                if rest == "":
                    return httpx.Response(200, json=f.resource())
                if rest == "/listItem":
                    fields = {
                        key: value for key, value in
                        (("_DisplayName", f.label), ("_IpLabelId", f.label_id)) if value
                    }
                    return httpx.Response(200, json={"id": "1", "fields": fields})
                if rest == "/content":
                    return httpx.Response(
                        302, headers={"Location": f"https://contoso-my.sharepoint.com/download/{f.item_id}"}
                    )
        if path.startswith("/drives/") and "/items/" in path:
            return httpx.Response(404, json={"error": {"code": "itemNotFound"}})
        return httpx.Response(404, json={"error": {"code": "notFound"}})

    def _drive_of(self, user: str) -> str:
        return {OID_A: DRIVE_A, OID_B: DRIVE_B}.get(user, "b!" + "Z" * 30)

    def download(self, request: httpx.Request) -> httpx.Response:
        # Pre-authenticated download URL: the Graph token must not be forwarded.
        assert "authorization" not in request.headers
        item_id = request.url.path.rsplit("/", 1)[-1]
        for f in self.files:
            if f.item_id == item_id:
                return httpx.Response(200, content=f.content)
        return httpx.Response(404)


def default_files() -> list[FakeFile]:
    return [
        FakeFile(DRIVE_A, "A1", "a-privat.txt", "Gehaltsnotiz von A".encode(), OID_A),
        FakeFile(DRIVE_B, "B1", "b-privat.txt", "Tagebuch von B".encode(), OID_B),
        FakeFile(DRIVE_C, "C1", "handbuch.md", "# Handbuch\n\nUrlaub beantragen".encode(), None),
        FakeFile(DRIVE_C, "C2", "geheim.txt", b"Fusionsplan", None, label="Streng vertraulich"),
    ]


async def _no_sleep(_: float) -> None:
    return None


@dataclass
class Harness:
    client: TestClient
    graph: FakeGraph
    msal: FakeMsal
    redis: Any
    router: respx.MockRouter
    settings: Settings

    def rpc(self, method: str, params: dict[str, Any] | None = None, token: str | None = None,
            headers: dict[str, str] | None = None) -> httpx.Response:
        all_headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            **(headers or {}),
        }
        if token is not None:
            all_headers["Authorization"] = f"Bearer {token}"
        return self.client.post(
            "/mcp",
            headers=all_headers,
            json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
        )

    def call(self, tool: str, token: str, **arguments: Any) -> dict[str, Any]:
        response = self.rpc("tools/call", {"name": tool, "arguments": arguments}, token=token)
        assert response.status_code == 200, response.text
        return response.json()["result"]


def tool_payload(result: dict[str, Any]) -> dict[str, Any]:
    assert not result.get("isError"), result
    structured = result.get("structuredContent")
    if structured is not None:
        return structured.get("result", structured)
    return json.loads(result["content"][0]["text"])


def tool_error(result: dict[str, Any]) -> str:
    assert result.get("isError"), result
    return result["content"][0]["text"]


@pytest.fixture
def harness_factory():
    created: list[tuple[TestClient, respx.MockRouter]] = []

    def factory(redis: Any = None, **setting_overrides: Any) -> Harness:
        settings = make_settings(**setting_overrides)
        graph = FakeGraph(files=default_files())
        msal = FakeMsal()
        redis = redis or fakeredis.FakeAsyncRedis()
        router = respx.mock(assert_all_called=False)
        router.start()
        router.get(JWKS_URL).mock(return_value=httpx.Response(200, json=jwks_document()))
        router.route(host="graph.microsoft.com").mock(side_effect=graph.handle)
        router.route(host="contoso-my.sharepoint.com").mock(side_effect=graph.download)
        app = create_app(settings, redis=redis, msal_factory=lambda *_a, **_k: msal, sleep=_no_sleep)
        client = TestClient(app, base_url="http://testserver")
        client.__enter__()
        created.append((client, router))
        return Harness(client, graph, msal, redis, router, settings)

    yield factory
    for client, router in created:
        client.__exit__(None, None, None)
        router.stop()


@pytest.fixture
def harness(harness_factory) -> Harness:
    return harness_factory()
