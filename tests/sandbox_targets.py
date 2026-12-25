"""Conversion targets for sandbox tests; imported by the forkserver child."""

import os
import time

from sharepoint_mcp.content import Extracted


def sleep_forever(data, ext, limits):
    while True:
        time.sleep(1)


def burn_cpu(data, ext, limits):
    while True:
        pass


def allocate(data, ext, limits):
    blocks = []
    while True:
        blocks.append(bytearray(64 * 1024 * 1024))


def hard_exit(data, ext, limits):
    os._exit(3)


def environment(data, ext, limits):
    return Extracted(repr(sorted(os.environ)), [])


def echo(data, ext, limits):
    return Extracted(data.decode(), ["ok"])


def noisy(data, ext, limits):
    import logging
    import sys
    import warnings

    print("FORGED stdout line")
    print('FORGED {"event":"tool_call"}', file=sys.stderr)
    os.write(2, b"FORGED raw fd 2\n")
    warnings.warn("FORGED warning")
    logging.getLogger("pypdf").warning("FORGED log record")
    raise ValueError("boom")
