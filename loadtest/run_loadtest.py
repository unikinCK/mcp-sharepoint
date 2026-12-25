"""Load test: N parallel users against the real HTTP server.

Mode 1 (default, reproducible): starts the MCP server in-process with uvicorn,
mocks Microsoft Graph/Entra with configurable latency and uses fakeredis. This
measures the overhead of this server (JWT validation, OBO cache, Redis, JSON,
conversion) under concurrency, not SharePoint itself.

Mode 2 (staging): ``--target https://mcp.example/mcp --tokens tokens.txt``
sends real requests; tokens.txt holds one valid MCP access token per line
(one per test user).

    python loadtest/run_loadtest.py --users 100 --iterations 10
"""

from __future__ import annotations

import argparse
import asyncio
import json
import random
import socket
import statistics
import sys
import time
import uuid
from collections import defaultdict
from pathlib import Path
from typing import Any

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))


ERROR_SAMPLES: list[str] = []


def percentile(values: list[float], pct: float) -> float:
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round(pct / 100 * len(ordered) + 0.5) - 1))
    return ordered[index]


async def user_session(
    client: httpx.AsyncClient, url: str, token: str, iterations: int,
    drive_id: str, item_id: str, results: dict[str, list[float]], errors: dict[str, int],
    think_ms: float = 0,
) -> None:
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    calls = [
        ("search", {"query": "Handbuch Urlaub", "scope": "all", "top": 10}),
        ("get_file_content", {"drive_id": drive_id, "item_id": item_id}),
        ("list_items", {"drive_id": "me", "top": 20}),
    ]
    for _ in range(iterations):
        for name, arguments in calls:
            body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": name, "arguments": arguments}}
            started = time.perf_counter()
            detail = ""
            try:
                response = await client.post(url, headers=headers, json=body)
                elapsed = time.perf_counter() - started
                result = response.json().get("result", {}) if response.status_code == 200 else {}
                ok = response.status_code == 200 and not result.get("isError")
                if not ok:
                    detail = f"HTTP {response.status_code}: {response.text[:200]}"
            except (httpx.HTTPError, KeyError, ValueError) as exc:
                elapsed, ok = time.perf_counter() - started, False
                detail = f"{type(exc).__name__}: {exc}"[:200]
            results[name].append(elapsed)
            if not ok:
                errors[name] += 1
                ERROR_SAMPLES.append(f"{name}: {detail}")
            if think_ms:
                await asyncio.sleep(random.uniform(0.5, 1.5) * think_ms / 1000)


async def run(
    url: str, tokens: list[str], iterations: int, drive_id: str, item_id: str, think_ms: float = 0,
) -> dict[str, Any]:
    results: dict[str, list[float]] = defaultdict(list)
    errors: dict[str, int] = defaultdict(int)
    limits = httpx.Limits(max_connections=len(tokens) * 2, max_keepalive_connections=len(tokens))
    async with httpx.AsyncClient(timeout=60, limits=limits) as client:
        started = time.perf_counter()
        await asyncio.gather(*(
            user_session(client, url, token, iterations, drive_id, item_id, results, errors, think_ms)
            for token in tokens
        ))
        wall = time.perf_counter() - started
    everything = [v for values in results.values() for v in values]
    report = {
        "users": len(tokens),
        "requests": len(everything),
        "errors": sum(errors.values()),
        "wall_seconds": round(wall, 2),
        "throughput_rps": round(len(everything) / wall, 1),
        "overall": summary(everything),
        "error_samples": ERROR_SAMPLES[:5],
        "per_tool": {name: {**summary(values), "errors": errors[name]} for name, values in results.items()},
    }
    return report


def summary(values: list[float]) -> dict[str, float]:
    return {
        "p50_ms": round(percentile(values, 50) * 1000, 1),
        "p95_ms": round(percentile(values, 95) * 1000, 1),
        "p99_ms": round(percentile(values, 99) * 1000, 1),
        "mean_ms": round(statistics.fmean(values) * 1000, 1),
        "max_ms": round(max(values) * 1000, 1),
    }


def _serve(port: int, graph_latency_ms: float, obo_latency_ms: float) -> None:
    """Child process: the MCP server with mocked Graph/Entra and fakeredis."""
    import logging

    import fakeredis
    import respx
    import uvicorn

    from conftest import JWKS_URL, FakeGraph, FakeMsal, default_files, jwks_document, make_settings
    from sharepoint_mcp.server import create_app, quiet_library_loggers

    quiet_library_loggers()
    logging.getLogger("sharepoint_mcp.audit").disabled = True
    graph = FakeGraph(files=default_files())
    latency = graph_latency_ms / 1000

    async def graph_handler(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(latency)
        return graph.handle(request)

    async def download_handler(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(latency)
        return graph.download(request)

    class SlowMsal(FakeMsal):
        def acquire_token_on_behalf_of(self, user_assertion, scopes, **kw):
            time.sleep(obo_latency_ms / 1000)
            return super().acquire_token_on_behalf_of(user_assertion, scopes, **kw)

    settings = make_settings(
        rate_limit_per_minute=1000, mcp_allowed_hosts=f"127.0.0.1:{port}", max_content_chars=100_000,
    )
    app = create_app(settings, redis=fakeredis.FakeAsyncRedis(), msal_factory=lambda *_a, **_k: SlowMsal())
    with respx.mock(assert_all_called=False) as router:
        router.get(JWKS_URL).mock(return_value=httpx.Response(200, json=jwks_document()))
        router.route(host="graph.microsoft.com").mock(side_effect=graph_handler)
        router.route(host="contoso-my.sharepoint.com").mock(side_effect=download_handler)
        uvicorn.run(
            app, host="127.0.0.1", port=port, log_level="warning", access_log=False,
            timeout_keep_alive=settings.mcp_keepalive_seconds,
        )


def in_process(args: argparse.Namespace) -> dict[str, Any]:
    import multiprocessing

    from conftest import DRIVE_C, make_token

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    # fork: the child must share the in-memory test signing key of conftest.
    server = multiprocessing.get_context("fork").Process(
        # Not daemonic: the server starts conversion child processes itself.
        target=_serve, args=(port, args.graph_latency_ms, args.obo_latency_ms), daemon=False,
    )
    server.start()
    try:
        deadline = time.time() + 30
        while time.time() < deadline:
            try:
                if httpx.get(f"http://127.0.0.1:{port}/healthz", headers={"Host": f"127.0.0.1:{port}"}).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.2)
        tokens = [make_token(str(uuid.uuid4())) for _ in range(args.users)]
        report = asyncio.run(run(
            f"http://127.0.0.1:{port}/mcp", tokens, args.iterations, DRIVE_C, "C1", args.think_ms,
        ))
    finally:
        server.terminate()
        server.join()
    report["setup"] = {
        "mode": "separate server process (1 uvicorn worker), Graph/Entra mocked",
        "graph_latency_ms_per_call": args.graph_latency_ms,
        "obo_latency_ms": args.obo_latency_ms,
        "think_ms": args.think_ms,
        "python": sys.version.split()[0],
    }
    return report


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--users", type=int, default=100)
    parser.add_argument("--iterations", type=int, default=10)
    parser.add_argument("--graph-latency-ms", type=float, default=80)
    parser.add_argument("--obo-latency-ms", type=float, default=150)
    parser.add_argument("--think-ms", type=float, default=0,
                        help="mean pause between a user's calls (0 = stress test)")
    parser.add_argument("--target", help="MCP URL for a staging run")
    parser.add_argument("--tokens", help="file with one MCP access token per line")
    parser.add_argument("--drive-id", default="")
    parser.add_argument("--item-id", default="")
    args = parser.parse_args()

    if args.target:
        tokens = [t.strip() for t in Path(args.tokens).read_text().splitlines() if t.strip()]
        report = asyncio.run(run(
            args.target, tokens, args.iterations, args.drive_id, args.item_id, args.think_ms,
        ))
    else:
        report = in_process(args)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
