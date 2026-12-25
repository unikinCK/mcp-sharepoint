"""Graph client: throttling, backoff, SSRF guard, safe errors."""

from __future__ import annotations

import httpx
import pytest
import respx

from conftest import make_settings
from sharepoint_mcp.errors import NotFound, Throttled, UpstreamError
from sharepoint_mcp.graph import GraphClient, make_http_client
from sharepoint_mcp.observability import GRAPH_THROTTLED

URL = "https://graph.microsoft.com/v1.0/me/drive"


class Sleeps:
    def __init__(self):
        self.delays: list[float] = []

    async def __call__(self, delay: float) -> None:
        self.delays.append(delay)


@pytest.fixture
async def graph():
    settings = make_settings(graph_max_retries=3, graph_max_retry_after_seconds=30)
    http = make_http_client(settings)
    sleeps = Sleeps()
    client = GraphClient(settings, http, sleep=sleeps)
    client.sleeps = sleeps  # type: ignore[attr-defined]
    yield client
    await http.aclose()


@respx.mock
async def test_429_retry_after_is_honoured(graph):
    route = respx.get(URL).mock(side_effect=[
        httpx.Response(429, headers={"Retry-After": "2"}),
        httpx.Response(503, headers={"Retry-After": "1"}),
        httpx.Response(200, json={"id": "ok"}),
    ])
    before = GRAPH_THROTTLED.labels(status="429")._value.get()
    assert await graph.get_json("/me/drive", "t") == {"id": "ok"}
    assert route.call_count == 3
    assert graph.sleeps.delays == [2.0, 1.0]
    assert GRAPH_THROTTLED.labels(status="429")._value.get() == before + 1


@respx.mock
async def test_exponential_backoff_without_retry_after(graph):
    respx.get(URL).mock(side_effect=[httpx.Response(429), httpx.Response(429), httpx.Response(200, json={})])
    await graph.get_json("/me/drive", "t")
    first, second = graph.sleeps.delays
    assert 0.5 <= first <= 0.75 and 1.0 <= second <= 1.25


@respx.mock
async def test_persistent_throttling_gives_friendly_error(graph):
    route = respx.get(URL).mock(return_value=httpx.Response(429, headers={"Retry-After": "1"}))
    with pytest.raises(Throttled) as exc:
        await graph.get_json("/me/drive", "t")
    assert route.call_count == 4  # 1 + 3 retries
    assert "ausgelastet" in exc.value.message


@respx.mock
async def test_too_long_retry_after_is_not_waited_for(graph):
    respx.get(URL).mock(return_value=httpx.Response(429, headers={"Retry-After": "3600"}))
    with pytest.raises(Throttled):
        await graph.get_json("/me/drive", "t")
    assert graph.sleeps.delays == []


@respx.mock
async def test_graph_error_details_are_not_exposed(graph):
    respx.get(URL).mock(return_value=httpx.Response(
        500, json={"error": {"code": "generalException", "message": "Bearer eyJ... leaked"}},
    ))
    with pytest.raises(UpstreamError) as exc:
        await graph.get_json("/me/drive", "t")
    assert "eyJ" not in exc.value.message and "generalException" not in exc.value.message


@respx.mock
async def test_404_maps_to_not_found(graph):
    respx.get(URL).mock(return_value=httpx.Response(404, json={}))
    with pytest.raises(NotFound):
        await graph.get_json("/me/drive", "t")


@respx.mock
async def test_redirect_to_foreign_host_is_blocked(graph):
    respx.get("https://graph.microsoft.com/v1.0/drives/x/items/y/content").mock(
        return_value=httpx.Response(302, headers={"Location": "https://evil.example.com/steal"})
    )
    evil = respx.get("https://evil.example.com/steal").mock(return_value=httpx.Response(200))
    with pytest.raises(Exception):
        await graph.download("/drives/x/items/y/content", "t", 1000)
    assert not evil.called


async def test_absolute_urls_are_refused(graph):
    with pytest.raises(ValueError):
        graph.url("https://evil.example.com/")
    with pytest.raises(ValueError):
        graph.url("me/drive")


@respx.mock
async def test_download_aborts_over_limit(graph):
    from sharepoint_mcp.graph import ContentTooLarge

    respx.get("https://graph.microsoft.com/v1.0/drives/x/items/y/content").mock(
        return_value=httpx.Response(200, content=b"x" * 5000)
    )
    with pytest.raises(ContentTooLarge):
        await graph.download("/drives/x/items/y/content", "t", 1000)


@respx.mock
async def test_timeouts_are_configured(graph):
    timeout = graph._http.timeout
    assert timeout.read == graph.settings.graph_timeout_seconds
    assert timeout.connect == graph.settings.graph_connect_timeout_seconds
