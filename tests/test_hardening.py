"""Hardening: hostile files, resource limits, labels, audit log."""

from __future__ import annotations

import io
import json
import logging
import struct
import time
import zipfile
import zlib

import fakeredis
import httpx
import pytest
from pydantic import ValidationError

from conftest import (
    COMPANY_SITE,
    DRIVE_B,
    DRIVE_C,
    OID_A,
    OID_B,
    FakeFile,
    make_settings,
    make_token,
    tool_error,
    tool_payload,
)
from sharepoint_mcp.audit import AUDIT_LOGGER_NAME
from sharepoint_mcp.content import ConversionError, Limits, convert
from sharepoint_mcp.sandbox import FAILED_MESSAGE, TIMEOUT_MESSAGE, convert_isolated

LIMITS = Limits(max_uncompressed_bytes=10 * 1024 * 1024, max_pdf_pages=5, max_sheet_rows=50,
                max_sheet_cols=20, max_sheets=3, max_chars=50_000)
MiB = 1024 * 1024


# --------------------------------------------------------------------- zip bombs


def _zip_with_entry(payload: bytes, declared_size: int) -> bytes:
    """Deflated zip whose directory claims ``declared_size`` for the entry."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", b"<Types/>")
        archive.writestr("word/document.xml", payload)
    data = bytearray(out.getvalue())
    info = zipfile.ZipFile(io.BytesIO(bytes(data))).getinfo("word/document.xml")
    struct.pack_into("<L", data, info.header_offset + 22, declared_size)  # local header
    central = data.find(b"PK\x01\x02" + bytes(data[data.find(b"PK\x01\x02") + 4:][:0]), 0)
    while central != -1:
        name_len = struct.unpack_from("<H", data, central + 28)[0]
        if bytes(data[central + 46:central + 46 + name_len]) == b"word/document.xml":
            struct.pack_into("<L", data, central + 24, declared_size)
            break
        central = data.find(b"PK\x01\x02", central + 4)
    return bytes(data)


def test_zip_bomb_with_tiny_declared_size_is_refused():
    bomb = _zip_with_entry(b"\0" * (300 * MiB), declared_size=10)
    assert len(bomb) < 1 * MiB
    with pytest.raises(ConversionError, match="zu groß"):
        convert(bomb, "docx", LIMITS)


def test_zip_bomb_with_plausible_declared_size_is_refused():
    payload = b"\0" * (300 * MiB)
    compressed = len(zlib.compress(payload, 9))
    bomb = _zip_with_entry(payload, declared_size=compressed + 100)
    started = time.perf_counter()
    with pytest.raises(ConversionError, match="zu groß"):
        convert(bomb, "docx", LIMITS)
    assert time.perf_counter() - started < 5  # stops right after the declared size


def test_honest_office_file_passes_zip_check():
    import docx

    document = docx.Document()
    document.add_paragraph("Hallo Welt")
    buffer = io.BytesIO()
    document.save(buffer)
    assert "Hallo Welt" in convert(buffer.getvalue(), "docx", LIMITS).text


# --------------------------------------------------------------------- amplification


def test_xlsx_wide_sheet_is_bounded():
    import openpyxl

    workbook = openpyxl.Workbook()
    sheet = workbook.active
    sheet["A1"] = "Kopf"
    sheet["XFD1"] = "weit rechts"
    for row in range(2, 40):
        sheet.cell(row=row, column=1, value=f"Zeile {row}")
    buffer = io.BytesIO()
    workbook.save(buffer)
    extracted = convert(buffer.getvalue(), "xlsx", LIMITS)
    assert "Kopf" in extracted.text and "weit rechts" not in extracted.text
    assert max(line.count("|") for line in extracted.text.splitlines()) <= LIMITS.max_sheet_cols + 1
    assert len(extracted.text) < 5_000


def test_xlsx_sheet_count_is_bounded():
    import openpyxl

    workbook = openpyxl.Workbook()
    for index in range(10):
        workbook.create_sheet(f"Blatt {index}")["A1"] = index
    buffer = io.BytesIO()
    workbook.save(buffer)
    extracted = convert(buffer.getvalue(), "xlsx", LIMITS)
    assert extracted.text.count("## Tabelle:") == LIMITS.max_sheets
    assert any("Tabellenblätter" in note for note in extracted.notes)


def test_docx_merged_cell_is_not_repeated():
    import docx

    document = docx.Document()
    table = document.add_table(rows=2, cols=2)
    table.cell(0, 0).text = "verbunden"
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn

    span = OxmlElement("w:gridSpan")
    span.set(qn("w:val"), "100000")
    table.cell(0, 0)._tc.get_or_add_tcPr().append(span)
    buffer = io.BytesIO()
    document.save(buffer)
    started = time.perf_counter()
    text = convert(buffer.getvalue(), "docx", LIMITS).text
    assert text.count("verbunden") == 1
    assert time.perf_counter() - started < 5


def test_character_budget_truncates_with_note():
    extracted = convert(b"x" * 80_000, "txt", LIMITS)
    assert len(extracted.text) == LIMITS.max_chars
    assert any("abgeschnitten" in note for note in extracted.notes)


# --------------------------------------------------------------------- sandbox


def isolated(target: str, *, timeout: float = 5, memory_mb: int = 256, data: bytes = b"x"):
    return convert_isolated(
        data, "txt", LIMITS, timeout=timeout, memory_bytes=memory_mb * MiB,
        target=f"sandbox_targets:{target}",
    )


def test_sandbox_returns_result():
    result = isolated("echo", data="Grüße".encode())
    assert result.text == "Grüße" and result.notes == ["ok"]


def test_sandbox_kills_hanging_conversion():
    started = time.perf_counter()
    with pytest.raises(ConversionError) as exc:
        isolated("sleep_forever", timeout=1)
    assert str(exc.value) == TIMEOUT_MESSAGE
    assert time.perf_counter() - started < 4


def test_sandbox_stops_cpu_burner():
    started = time.perf_counter()
    with pytest.raises(ConversionError):
        isolated("burn_cpu", timeout=1)
    assert time.perf_counter() - started < 4


def test_sandbox_memory_limit_turns_oom_into_error():
    with pytest.raises(ConversionError) as exc:
        isolated("allocate", memory_mb=256, timeout=20)
    assert str(exc.value) == FAILED_MESSAGE


def test_sandbox_crash_is_reported():
    with pytest.raises(ConversionError) as exc:
        isolated("hard_exit")
    assert str(exc.value) == FAILED_MESSAGE


def test_sandbox_child_has_no_environment(monkeypatch):
    monkeypatch.setenv("TOKEN_CACHE_ENCRYPTION_KEY", "geheim")
    assert isolated("environment").text == "[]"


def test_conversion_slots_per_user(harness_factory):
    import anyio

    from sharepoint_mcp.errors import Busy

    h = harness_factory(max_conversions_per_user=1, tool_queue_timeout_seconds=0.3)
    service = h.client.app.runtime.service

    async def scenario():
        async with service._user_slot(OID_A):
            with pytest.raises(Busy):
                async with service._user_slot(OID_A):
                    pass
            async with service._user_slot(OID_B):
                pass
        assert service._conversions_by_user == {}

    anyio.run(scenario)


def test_waiting_for_conversion_slot_is_bounded(harness_factory):
    import anyio

    from sharepoint_mcp.errors import Busy

    h = harness_factory(max_concurrent_conversions=1, tool_queue_timeout_seconds=0.2)
    service = h.client.app.runtime.service

    async def scenario():
        async with service._bounded(service._conversion_slots):
            with pytest.raises(Busy):
                async with service._bounded(service._conversion_slots):
                    pass

    anyio.run(scenario)


# --------------------------------------------------------------------- labels


def test_search_snippet_of_blocked_file_is_removed(harness):
    payload = tool_payload(harness.call("search", make_token(OID_A), query="x", scope="company"))
    by_title = {r["source"]["title"]: r for r in payload["results"]}
    assert by_title["geheim.txt"]["snippet"] == ""
    assert by_title["geheim.txt"]["contentBlocked"] is True
    assert by_title["handbuch.md"]["snippet"]
    assert "contentBlocked" not in by_title["handbuch.md"]


def test_search_snippet_removed_when_label_unknown(harness):
    harness.graph.overrides[f"/drives/{DRIVE_C}/items/C1/listItem"] = httpx.Response(503, json={})
    payload = tool_payload(harness.call("search", make_token(OID_A), query="x", scope="company"))
    handbuch = next(r for r in payload["results"] if r["source"]["title"] == "handbuch.md")
    assert handbuch["snippet"] == ""


def test_snippets_need_no_label_check_without_blocklist(harness_factory):
    h = harness_factory(blocked_sensitivity_labels="")
    payload = tool_payload(h.call("search", make_token(OID_A), query="x", scope="company"))
    assert all(r["snippet"] for r in payload["results"])
    assert not any(c.endswith("/listItem") for c in h.graph.calls)


@pytest.mark.parametrize("label,blocked", [
    ("Streng vertraulich", True),
    ("streng VERTRAULICH", True),
    ("Streng vertraulich\\Alle Mitarbeitenden", True),
    ("Streng vertraulich/Projekt X", True),
    ("Streng vertraulich - Nur Vorstand", True),
    ("Streng vertraulichkeit egal", False),
    ("Intern", False),
])
def test_sub_labels_of_blocked_parent_are_blocked(harness, label, blocked):
    harness.graph.files.append(FakeFile(DRIVE_C, "L1", "label.txt", b"Inhalt", None, label=label))
    payload = tool_payload(harness.call("get_file_content", make_token(OID_A), drive_id=DRIVE_C, item_id="L1"))
    assert payload["contentBlocked"] is blocked
    assert (payload["content"] is None) is blocked


def test_label_guid_blocks_sub_label(harness_factory):
    sub_label = "0e9f3f1c-1111-4a4a-8b8b-123456789abc"
    h = harness_factory(blocked_sensitivity_labels=sub_label.upper())
    h.graph.files.append(FakeFile(DRIVE_C, "L2", "x.txt", b"Inhalt", None,
                                  label="Vorstand", label_id=sub_label))
    payload = tool_payload(h.call("get_file_content", make_token(OID_A), drive_id=DRIVE_C, item_id="L2"))
    assert payload["contentBlocked"] is True and payload["content"] is None


# --------------------------------------------------------------------- network


@pytest.mark.parametrize("method", ["GET", "DELETE", "PUT"])
def test_non_post_is_405_with_and_without_token(harness, method):
    for headers in ({}, {"Authorization": f"Bearer {make_token()}"}):
        response = harness.client.request(
            method, "/mcp", headers={"Accept": "application/json, text/event-stream", **headers}
        )
        assert response.status_code == 405
        assert response.headers["allow"] == "POST"


@pytest.mark.parametrize("body", [
    b'{"jsonrpc":"2.0","id":1,"method":["tools/list"]}',
    b'{"jsonrpc":"2.0","id":1,"method":{"a":1}}',
    b'[{"jsonrpc":"2.0","id":1,"method":"tools/list"},{"method":["x"]}]',
    b"[" * 200_000,
    b"\xff\xfe",
])
def test_malformed_unauthenticated_bodies_get_401_not_500(harness, body):
    response = harness.client.post(
        "/mcp", content=body,
        headers={"Accept": "application/json, text/event-stream", "Content-Type": "application/json"},
    )
    # 413 when the body exceeds the small limit for requests without a token.
    assert response.status_code in (401, 413)


async def test_slow_unauthenticated_body_times_out():
    import anyio

    from sharepoint_mcp.auth import AuthMiddleware

    async def app(scope, receive, send):  # pragma: no cover - must not be reached
        raise AssertionError("request must not reach the app")

    middleware = AuthMiddleware(app, make_settings(request_body_timeout_seconds=0.2), validator=None)
    sent: list[dict] = []

    async def receive():
        await anyio.sleep(30)

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "method": "POST", "path": "/mcp", "headers": [], "query_string": b""}
    started = time.perf_counter()
    await middleware(scope, receive, send)
    assert sent[0]["status"] == 408
    assert time.perf_counter() - started < 2


# --------------------------------------------------------------------- audit and logs


def test_audit_key_is_required():
    for value in (None, "", "kurz", "bitte-zufaellig-erzeugen", "x" * 31, "k" * 40, "0" * 64):
        with pytest.raises(ValueError):
            make_settings(audit_hash_key=value).audit_key()
    key = "3f9c2a71e0b84d5c9a6f1e2d3c4b5a69"
    assert make_settings(audit_hash_key=key).audit_key() == key


def test_audit_key_from_file(tmp_path):
    key_file = tmp_path / "audit-key"
    key = "9b1e4c7a2f5d8e0b3a6c9f2e5d8b1a4c7f0e3d6a9c2b5e8f1a4d7c0b3e6a9f2d"
    key_file.write_text("\ufeff" + key + "\r\n", encoding="utf-8")
    settings = make_settings(audit_hash_key=None, audit_hash_key_file=str(key_file))
    assert settings.audit_key() == key


def test_server_refuses_to_start_without_audit_key():
    from sharepoint_mcp.server import create_app

    with pytest.raises(ValueError, match="AUDIT_HASH_KEY"):
        create_app(make_settings(audit_hash_key=None), redis=fakeredis.FakeAsyncRedis())


def test_settings_errors_do_not_echo_secrets():
    secret = "SUPERGEHEIM-" + "z" * 40
    with pytest.raises(ValidationError) as exc:
        make_settings(audit_hash_key=secret, redis_url=f"redis://:{secret}@redis:6379/0",
                      enable_write_tools=True)
    assert secret not in str(exc.value)
    assert secret not in repr(make_settings(redis_url=f"redis://:{secret}@redis:6379/0"))


def audit_entries(caplog) -> list[dict]:
    return [json.loads(r.getMessage()) for r in caplog.records if r.name == AUDIT_LOGGER_NAME]


@pytest.fixture
def audit_log(caplog):
    logger = logging.getLogger(AUDIT_LOGGER_NAME)
    logger.addHandler(caplog.handler)
    yield caplog
    logger.removeHandler(caplog.handler)


def test_rejected_tool_calls_are_audited_and_rate_limited(harness_factory, audit_log):
    h = harness_factory(rate_limit_per_minute=2)
    token = make_token(OID_A)
    assert h.call("no_such_tool", token)["isError"]
    assert h.call("get_file_content", token, drive_id="../etc", item_id="1")["isError"]
    assert "Zu viele Anfragen" in tool_error(h.call("list_sites", token, scope="company"))
    statuses = [(e["tool"], e["status"]) for e in audit_entries(audit_log) if e["event"] == "tool_call"]
    assert statuses == [
        ("no_such_tool", "unknown_tool"),
        ("get_file_content", "invalid_input"),
        ("list_sites", "rate_limited"),
    ]
    assert all(e["oid"] == OID_A for e in audit_entries(audit_log) if e["event"] == "tool_call")


def test_forged_tool_name_does_not_reach_logs_verbatim(harness, audit_log):
    forged = 'x\n{"event":"tool_call","oid":"fremd"}'
    harness.call(forged, make_token(OID_A))
    entry = [e for e in audit_entries(audit_log) if e["event"] == "tool_call"][-1]
    assert entry["tool"] == "<invalid>" and entry["status"] == "unknown_tool"


def test_denied_access_is_attributed_in_audit(harness, audit_log):
    harness.call("get_file_content", make_token(OID_A), drive_id=DRIVE_B, item_id="B1")
    entry = [e for e in audit_entries(audit_log) if e["event"] == "tool_call"][-1]
    assert entry["status"] == "not_found"
    assert entry["item_ids"] == ["B1"] and entry["drive_id"] == DRIVE_B
    assert entry["scope"] == "personal"


def test_list_access_is_attributed_in_audit(harness, audit_log):
    list_id = "12345678-1234-1234-1234-123456789012"
    harness.call("get_list_items", make_token(OID_A), site_id=COMPANY_SITE, list_id=list_id)
    entry = [e for e in audit_entries(audit_log) if e["event"] == "tool_call"][-1]
    assert entry["site_id"] == COMPANY_SITE and entry["list_id"] == list_id


def test_safe_log_filter_escapes_and_suppresses():
    from sharepoint_mcp.server import SafeLogFilter

    def run(msg, *args):
        record = logging.LogRecord("mcp", logging.WARNING, __file__, 1, msg, args, None)
        SafeLogFilter().filter(record)
        return record.getMessage()

    forged = run("Tool '%s' not listed", 'x\n{"event":"tool_call"}\r')
    assert "\n" not in forged and "\r" not in forged and "\\x0a" in forged
    validation = run("Failed to validate request: 1 validation error input_value='Gehaltsliste'")
    assert "Gehaltsliste" not in validation


def test_tool_spans_carry_no_exception_details(harness, monkeypatch):
    from opentelemetry import trace
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    trace.set_tracer_provider(provider)
    if trace.get_tracer_provider() is not provider:
        pytest.skip("a tracer provider was already installed in this process")

    async def boom(*_a, **_k):
        raise RuntimeError("geheimes Detail /etc/passwd")

    monkeypatch.setattr(harness.client.app.runtime.service, "list_sites", boom)
    harness.call("list_sites", make_token(), scope="company")
    span = next(s for s in exporter.get_finished_spans() if s.name == "tool.list_sites")
    assert span.status.description == "RuntimeError"
    assert not span.events
    assert "geheimes" not in str(span.to_json())


# --------------------------------------------------------------------- token cache


def test_cache_ttl_is_capped(harness_factory):
    from sharepoint_mcp.token_cache import cache_key

    h = harness_factory(token_cache_max_ttl_seconds=600)
    h.call("list_sites", make_token(OID_A), scope="personal")

    async def ttl():
        return await h.redis.ttl(cache_key(h.settings.tenant_id, OID_A, h.settings.graph_scopes))

    assert 0 < h.client.portal.call(ttl) <= 600


# --------------------------------------------------------------------- app-only credential


def _write_cert(path):
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, path.name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256()))
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()) + cert.public_bytes(serialization.Encoding.PEM)
    path.write_bytes(pem)
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def test_app_only_uses_its_own_certificate(tmp_path):
    from sharepoint_mcp.credentials import build_client_credential

    delegated_cert = _write_cert(tmp_path / "delegated.pem")
    app_only_cert = _write_cert(tmp_path / "app-only.pem")
    settings = make_settings(
        cert_path=str(tmp_path / "delegated.pem"),
        enable_app_only_company=True,
        app_only_client_id="44444444-aaaa-4bbb-8ccc-555555555555",
        app_only_cert_path=str(tmp_path / "app-only.pem"),
    )
    assert build_client_credential(settings)["public_certificate"].strip() == delegated_cert.strip()
    assert build_client_credential(settings, app_only=True)["public_certificate"].strip() == app_only_cert.strip()


def test_app_only_credentials_must_be_complete_and_distinct():
    with pytest.raises(ValidationError):
        make_settings(app_only_client_id="44444444-aaaa-4bbb-8ccc-555555555555")
    with pytest.raises(ValidationError):
        make_settings(app_only_client_id="22222222-2222-2222-2222-222222222222",
                      app_only_cert_path="/x.pem")


# --------------------------------------------------------------------- follow-up fixes


def test_incompressible_media_is_not_a_zip_bomb():
    import os as _os

    import docx

    document = docx.Document()
    document.add_paragraph("Mit Anhang")
    buffer = io.BytesIO()
    document.save(buffer)
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(buffer.getvalue())) as src, \
            zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as dst:
        for info in src.infolist():
            dst.writestr(info.filename, src.read(info.filename))
        dst.writestr("word/media/video.bin", _os.urandom(8 * MiB))
    assert "Mit Anhang" in convert(out.getvalue(), "docx", LIMITS).text


def test_zip_check_is_linear_for_high_ratio_entries():
    bomb = _zip_with_entry(b"\0" * (150 * MiB), declared_size=150 * MiB)
    limits = Limits(max_uncompressed_bytes=200 * MiB, max_pdf_pages=5, max_sheet_rows=5)
    started = time.perf_counter()
    with pytest.raises(ConversionError):
        convert(bomb, "docx", limits)  # passes the zip check, fails later as invalid XML
    assert time.perf_counter() - started < 10


def test_sandbox_child_output_never_reaches_parent_streams():
    """Fresh interpreter, so the forkserver inherits the captured stdout/stderr."""
    import os as _os
    import subprocess
    import sys

    code = (
        "from sharepoint_mcp.content import Limits\n"
        "from sharepoint_mcp.sandbox import convert_isolated\n"
        "L = Limits(max_uncompressed_bytes=1000, max_pdf_pages=1, max_sheet_rows=1)\n"
        "try:\n"
        "    convert_isolated(b'x', 'txt', L, timeout=5, memory_bytes=256 * 1024 * 1024,\n"
        "                     target='sandbox_targets:noisy')\n"
        "except Exception as exc:\n"
        "    print('parent saw', type(exc).__name__)\n"
    )
    tests_dir = _os.path.dirname(__file__)
    env = {**_os.environ, "PYTHONPATH": tests_dir + _os.pathsep + _os.environ.get("PYTHONPATH", "")}
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                            timeout=60, env=env, cwd=tests_dir)
    assert "parent saw ConversionError" in result.stdout
    assert "FORGED" not in result.stdout and "FORGED" not in result.stderr, result.stderr


def test_non_bmp_text_fits_reply_channel():
    text = "\U0001F600" * 40_000  # emoji, 4 bytes UTF-8, 12 bytes as JSON \u escapes
    result = isolated("echo", data=text.encode("utf-8"))
    assert result.text == text


def test_label_matching_is_normalized(harness_factory):
    guid = "0e9f3f1c-1111-4a4a-8b8b-123456789abc"
    h = harness_factory(blocked_sensitivity_labels=f"{{{guid.upper()}}},Streng\u00a0Vertraulich")
    service = h.client.app.runtime.service
    assert service._label_blocked(None, guid)
    assert service._label_blocked("Streng  vertraulich", None)
    assert service._label_blocked("STRENG VERTRAULICH\\Vorstand", None)
    assert not service._label_blocked("Streng vertraulichkeit", None)


def test_failing_label_check_does_not_fail_search(harness, monkeypatch):
    service = harness.client.app.runtime.service

    async def broken(*_a, **_k):
        raise RuntimeError("kaputt")

    monkeypatch.setattr(service, "_check_label", broken)
    payload = tool_payload(harness.call("search", make_token(OID_A), query="x", scope="company"))
    assert payload["results"] and all(r["snippet"] == "" for r in payload["results"])


def test_early_error_responses_close_the_connection(harness):
    response = harness.client.get("/mcp")
    assert response.status_code == 405 and response.headers["connection"] == "close"
    response = harness.rpc("tools/call", {"name": "search", "arguments": {}})
    assert response.status_code == 401 and response.headers["connection"] == "close"


def test_unsupported_type_is_not_downloaded(harness):
    harness.graph.files.append(FakeFile(DRIVE_C, "E1", "tool.exe", b"MZ", None))
    payload = tool_payload(harness.call("get_file_content", make_token(OID_A), drive_id=DRIVE_C, item_id="E1"))
    assert payload["content"] is None and "nicht unterstützt" in payload["notice"]
    assert not any(c.endswith("/E1/content") for c in harness.graph.calls)


def test_invalid_redis_url_does_not_leak_password():
    from sharepoint_mcp.server import build_runtime

    with pytest.raises(ValueError) as exc:
        build_runtime(make_settings(redis_url="redis://:pw/with?SUPERGEHEIM#x@host:notaport/0"))
    assert "SUPERGEHEIM" not in str(exc.value)


def test_long_log_lines_are_truncated():
    from sharepoint_mcp.server import SafeLogFilter

    record = logging.LogRecord("mcp", logging.WARNING, __file__, 1, "x" * 50_000, None, None)
    SafeLogFilter().filter(record)
    assert len(record.getMessage()) < 1_100


def test_app_only_msal_app_uses_app_only_registration(tmp_path, monkeypatch):
    import sharepoint_mcp.obo as obo

    _write_cert(tmp_path / "delegated.pem")
    _write_cert(tmp_path / "app-only.pem")
    settings = make_settings(
        cert_path=str(tmp_path / "delegated.pem"), enable_app_only_company=True,
        app_only_client_id="44444444-aaaa-4bbb-8ccc-555555555555",
        app_only_cert_path=str(tmp_path / "app-only.pem"),
    )
    created = []
    monkeypatch.setattr(obo.msal, "ConfidentialClientApplication",
                        lambda **kwargs: created.append(kwargs) or object())
    obo.default_msal_factory(settings, app_only=False)
    obo.default_msal_factory(settings, app_only=True)
    assert created[0]["client_id"] == settings.client_id
    assert created[1]["client_id"] == "44444444-aaaa-4bbb-8ccc-555555555555"
    assert created[0]["client_credential"]["public_certificate"] != created[1]["client_credential"]["public_certificate"]


def test_docx_merged_cells_keep_column_positions():
    import docx

    document = docx.Document()
    table = document.add_table(rows=2, cols=3)
    merged = table.cell(0, 0).merge(table.cell(0, 1))
    merged.text = "AB"
    table.cell(0, 2).text = "C"
    for index, value in enumerate(("1", "2", "3")):
        table.cell(1, index).text = value
    buffer = io.BytesIO()
    document.save(buffer)
    lines = [line for line in convert(buffer.getvalue(), "docx", LIMITS).text.splitlines() if line.startswith("|")]
    assert lines[0] == "| AB |  | C |"
    assert lines[2] == "| 1 | 2 | 3 |"


def test_table_header_covers_wider_rows_and_empty_sheet_is_marked():
    import openpyxl

    workbook = openpyxl.Workbook()
    sheet = workbook.active
    sheet["A1"] = "Kopf"
    sheet["A2"], sheet["B2"], sheet["C2"] = "a", "b", "c"
    workbook.create_sheet("Leer")
    buffer = io.BytesIO()
    workbook.save(buffer)
    text = convert(buffer.getvalue(), "xlsx", LIMITS).text
    assert "| Kopf |  |  |\n|---|---|---|" in text
    assert "## Tabelle: Leer\n\n(leer)" in text


def test_xlsx_full_width_rows_get_a_note():
    import openpyxl

    workbook = openpyxl.Workbook()
    sheet = workbook.active
    for column in range(1, LIMITS.max_sheet_cols + 5):
        sheet.cell(row=1, column=column, value=column)
    buffer = io.BytesIO()
    workbook.save(buffer)
    notes = convert(buffer.getvalue(), "xlsx", LIMITS).notes
    assert any("höchstens" in note and "Spalten" in note for note in notes)


def test_failed_conversion_is_not_retried_for_same_version(harness):
    harness.graph.files.append(FakeFile(DRIVE_C, "K1", "kaputt.xlsx", b"kein zip", None))
    token = make_token(OID_A)
    first = tool_payload(harness.call("get_file_content", token, drive_id=DRIVE_C, item_id="K1"))
    second = tool_payload(harness.call("get_file_content", make_token(OID_B), drive_id=DRIVE_C, item_id="K1"))
    assert first["content"] is None and second["notice"] == first["notice"]
    assert sum(c.endswith("/K1/content") for c in harness.graph.calls) == 1


def test_unauthenticated_body_limit_is_small(harness):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"x": "y" * 70_000}})
    response = harness.client.post(
        "/mcp", content=body,
        headers={"Accept": "application/json, text/event-stream", "Content-Type": "application/json"},
    )
    assert response.status_code == 413


def test_validation_log_lines_drop_payload():
    from sharepoint_mcp.server import SafeLogFilter

    record = logging.LogRecord(
        "root", logging.WARNING, __file__, 1,
        "Failed to validate notification: bad. Message was: {'secret': 'Gehaltsliste'}", None, None,
    )
    SafeLogFilter().filter(record)
    assert "Gehaltsliste" not in record.getMessage()


def test_snippet_label_checks_are_time_bounded(harness, monkeypatch):
    import anyio

    import sharepoint_mcp.service as service_module

    monkeypatch.setattr(service_module, "_SNIPPET_LABEL_BUDGET_SECONDS", 0.3)
    service = harness.client.app.runtime.service

    async def slow(*_a, **_k):
        await anyio.sleep(30)

    monkeypatch.setattr(service, "_check_label", slow)
    started = time.perf_counter()
    payload = tool_payload(harness.call("search", make_token(OID_A), query="x", scope="company"))
    assert time.perf_counter() - started < 5
    assert all(r["snippet"] == "" for r in payload["results"])


async def test_slow_authenticated_body_times_out():
    import anyio

    from sharepoint_mcp.auth import AuthMiddleware

    class Validator:
        async def validate(self, token):
            from sharepoint_mcp.auth import Principal

            return Principal(tid="t", oid="o", upn="u", scopes=frozenset(), roles=frozenset(),
                             client_app_id="c", expires_at=0, token=token)

    async def app(scope, receive, send):  # pragma: no cover - must not be reached
        raise AssertionError("request must not reach the app")

    middleware = AuthMiddleware(app, make_settings(request_body_timeout_seconds=0.2), Validator())
    sent: list[dict] = []

    async def receive():
        await anyio.sleep(30)

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "method": "POST", "path": "/mcp", "query_string": b"",
             "headers": [(b"authorization", b"Bearer x")]}
    started = time.perf_counter()
    await middleware(scope, receive, send)
    assert sent[0]["status"] == 408 and time.perf_counter() - started < 2


def test_tools_call_with_malformed_params_is_audited(harness, audit_log):
    for params in ({"arguments": {}}, {"name": "search", "arguments": "kein Objekt"}):
        response = harness.rpc("tools/call", params, token=make_token(OID_A))
        assert response.status_code == 200
    entries = [e for e in audit_entries(audit_log) if e["event"] == "tool_call"]
    assert len(entries) == 2
    assert all(e["tool"] == "<invalid>" and e["status"] == "invalid_input" and e["oid"] == OID_A
               for e in entries)


def test_second_read_of_same_user_waits_for_slot(harness_factory):
    import anyio

    h = harness_factory(max_conversions_per_user=1, tool_queue_timeout_seconds=2)
    service = h.client.app.runtime.service
    order: list[str] = []

    async def scenario():
        async def first():
            async with service._user_slot(OID_A):
                order.append("first")
                await anyio.sleep(0.3)

        async def second():
            await anyio.sleep(0.05)
            async with service._user_slot(OID_A):
                order.append("second")

        async with anyio.create_task_group() as group:
            group.start_soon(first)
            group.start_soon(second)

    anyio.run(scenario)
    assert order == ["first", "second"]


def test_list_item_snippets_are_withheld_not_blocked(harness):
    from sharepoint_mcp.service import SharePointService

    results = [{"type": "listItem", "snippet": "Inhalt", "source": {"driveId": None, "itemId": "1"}}]
    service: SharePointService = harness.client.app.runtime.service

    import anyio

    anyio.run(service._redact_blocked_snippets, harness.client.app.runtime.service.graph, "t", results)
    assert results[0]["snippet"] == "" and results[0]["snippetWithheld"] is True
    assert "contentBlocked" not in results[0]
