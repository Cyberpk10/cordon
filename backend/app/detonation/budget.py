"""Per-provider call budgets (sliding windows), so Cordon stays inside each scanner's quota and
terms. Per process: the backend runs as a single instance. Over budget -> the call is skipped and
recorded as status "quota", never queued past the limit."""

from __future__ import annotations

import threading
import time
from collections import deque

from app.core.config import settings

_lock = threading.Lock()
_calls: dict[str, deque[float]] = {}


def _limits(provider: str) -> list[tuple[float, int]]:
    if provider == "urlscan":
        return [(86400.0, settings.urlscan_daily_budget)]
    if provider == "virustotal":
        return [(60.0, settings.vt_per_minute_budget), (86400.0, settings.vt_daily_budget)]
    return []


def take(provider: str, now: float | None = None) -> bool:
    """Reserve one call. False when any window for this provider is full."""
    t = time.monotonic() if now is None else now
    with _lock:
        q = _calls.setdefault(provider, deque())
        while q and t - q[0] > 86400.0:
            q.popleft()
        for window, limit in _limits(provider):
            if sum(1 for c in q if t - c <= window) >= limit:
                return False
        q.append(t)
        return True


def reset() -> None:
    with _lock:
        _calls.clear()
