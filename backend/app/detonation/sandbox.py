"""Launches the isolated static worker (static_worker.py) and reads its JSON. Never raises.

The worker runs as a separate interpreter with -I -S -B (no environment, no site-packages, no
bytecode writes), an empty environment, a fresh temp directory as cwd and stdin as its only
input. It caps its own resources and blocks networking before reading input; this side adds a
wall-clock timeout and drops the temp directory afterwards. The backend process never parses an
attachment's internals itself.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import tempfile

logger = logging.getLogger(__name__)

WORKER_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static_worker.py")
TIMEOUT_SECONDS = 15
MAX_OUTPUT = 1024 * 1024


def _run(args: list[str], stdin: bytes, timeout: float) -> dict | None:
    with tempfile.TemporaryDirectory(prefix="cordon-static-") as tmp:
        try:
            proc = subprocess.run(
                [sys.executable, "-I", "-S", "-B", WORKER_PATH, *args],
                input=stdin,
                capture_output=True,
                timeout=timeout,
                env={},
                cwd=tmp,
                close_fds=True,
                check=False,
            )
        except subprocess.TimeoutExpired:
            logger.warning("Static worker timed out after %ss", timeout)
            return None
        except OSError:
            logger.exception("Static worker could not start")
            return None
    if proc.returncode != 0:
        logger.warning("Static worker exited with %s", proc.returncode)
        return None
    try:
        out = json.loads(proc.stdout[:MAX_OUTPUT].decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    return out if isinstance(out, dict) else None


def analyze_raw_email(raw: bytes, timeout: float = TIMEOUT_SECONDS) -> dict | None:
    """{"isolation": {...}, "attachments": [...]}, or None if the worker failed or timed out."""
    return _run([], raw, timeout)


def probe(args: list[str], timeout: float = TIMEOUT_SECONDS) -> dict | None:
    """Run one of the worker's isolation probes (tests only)."""
    return _run(args, b"", timeout)
