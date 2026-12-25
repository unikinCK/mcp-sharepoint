"""Run the conversion of untrusted files in a short-lived child process.

Parsers for Office/PDF files process attacker-controlled input. Inside the
server process a crafted file could exhaust memory (OOM kill of the whole
replica) or bind a CPU core indefinitely. Each conversion therefore runs in a
child process with

* an address-space limit (``RLIMIT_AS``): allocation fails with MemoryError
  instead of the container being OOM-killed,
* a CPU-time limit (``RLIMIT_CPU``) and a wall-clock timeout after which the
  parent kills the child,
* no inherited environment variables.

Children are forked from a forkserver with the parsers preloaded, so a
conversion starts in a few milliseconds. The result travels back as JSON over
a pipe, never as a pickle: even a parser exploit in the child cannot make the
parent unpickle attacker-controlled objects.
"""

from __future__ import annotations

import importlib
import json
import logging
import multiprocessing
import os
import resource
import threading
import time
import warnings
from multiprocessing.connection import Connection
from typing import Any

from .content import ConversionError, Extracted, Limits

logger = logging.getLogger(__name__)

DEFAULT_TARGET = "sharepoint_mcp.content:convert"
_PRELOAD = ["sharepoint_mcp.content", "docx", "openpyxl", "pptx", "pypdf"]
TIMEOUT_MESSAGE = (
    "Die Datei konnte nicht in der vorgesehenen Zeit verarbeitet werden und wird "
    "nicht ausgeliefert."
)
FAILED_MESSAGE = (
    "Die Datei konnte nicht verarbeitet werden (Ressourcenlimit überschritten oder "
    "Datei beschädigt)."
)

_context: Any = None
_context_lock = threading.Lock()


def _get_context() -> Any:
    global _context
    with _context_lock:
        if _context is None:
            ctx = multiprocessing.get_context("forkserver")
            ctx.set_forkserver_preload(_PRELOAD)
            _context = ctx
        return _context


def _resolve(target: str) -> Any:
    module, _, name = target.partition(":")
    return getattr(importlib.import_module(module), name)


def _child(conn: Connection, target: str, ext: str, limits: Limits,
           memory_bytes: int, cpu_seconds: int) -> None:
    # Nothing the parsers print may reach the container log: warnings and log
    # records can quote document content (log forging, data in logs).
    logging.disable(logging.CRITICAL)
    warnings.simplefilter("ignore")
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, 1)
        os.dup2(devnull, 2)
    except OSError:
        pass
    os.environ.clear()
    for limit, value in (
        (resource.RLIMIT_AS, (memory_bytes, memory_bytes)),
        (resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds + 1)),
    ):
        try:
            resource.setrlimit(limit, value)
        except (ValueError, OSError):  # e.g. macOS dev hosts; the container is Linux
            pass
    try:
        data = conn.recv_bytes()
        result = _resolve(target)(data, ext, limits)
        reply = {"ok": True, "text": result.text, "notes": list(result.notes)}
    except ConversionError as exc:
        reply = {"ok": False, "error": str(exc)}
    except MemoryError:
        reply = {"ok": False, "error": FAILED_MESSAGE}
    except BaseException:  # noqa: BLE001 - nothing may escape the child unreported
        reply = {"ok": False, "error": FAILED_MESSAGE}
    try:
        conn.send_bytes(json.dumps(reply, ensure_ascii=False).encode("utf-8"))
    except BaseException:  # noqa: BLE001 - parent treats a silent child as failure
        pass
    finally:
        conn.close()


def convert_isolated(
    data: bytes,
    ext: str,
    limits: Limits,
    *,
    timeout: float,
    memory_bytes: int,
    target: str = DEFAULT_TARGET,
) -> Extracted:
    """Blocking; call from a worker thread. Raises ConversionError on any failure."""
    ctx = _get_context()
    parent, child = ctx.Pipe(duplex=True)
    process = ctx.Process(
        target=_child,
        args=(child, target, ext, limits, memory_bytes, max(1, int(timeout) + 1)),
        daemon=True,
    )
    started = time.monotonic()
    try:
        process.start()
    except Exception:
        # e.g. the server itself runs as a daemonic multiprocessing child
        logger.exception("could not start conversion child process")
        parent.close()
        child.close()
        raise ConversionError(FAILED_MESSAGE) from None
    child.close()
    # The reply holds at most max_chars characters: ≤ 4 bytes each in UTF-8,
    # ≤ 6 for JSON-escaped control characters (ensure_ascii=False), plus notes.
    max_reply = limits.max_chars * 6 + 64 * 1024
    try:
        parent.send_bytes(data)
        remaining = timeout - (time.monotonic() - started)
        if remaining <= 0 or not parent.poll(remaining):
            logger.warning("conversion timed out after %.0fs (ext=%s)", timeout, ext)
            raise ConversionError(TIMEOUT_MESSAGE)
        raw = parent.recv_bytes(max_reply)
    except (EOFError, OSError):
        logger.warning("conversion child failed (ext=%s, exitcode=%s)", ext, process.exitcode)
        raise ConversionError(FAILED_MESSAGE) from None
    finally:
        parent.close()
        if process.is_alive():
            process.kill()
        process.join(5)
    try:
        reply = json.loads(raw)
        if reply.get("ok"):
            text = reply["text"]
            notes = reply.get("notes") or []
            if not isinstance(text, str) or not all(isinstance(n, str) for n in notes):
                raise ValueError("unexpected reply")
            return Extracted(text, notes)
        error = reply.get("error")
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ConversionError(FAILED_MESSAGE) from None
    # The message is shown to the user; never trust more than a short string.
    if isinstance(error, str) and 0 < len(error) <= 300:
        raise ConversionError(error)
    raise ConversionError(FAILED_MESSAGE)
