"""Rate limiting for the auth endpoints (M8 Stage 2, expanded in the Stage 5 security-hardening
pass) — login, signup, password-reset request/confirm, refresh, and invite-accept are the
endpoints an attacker would brute-force, credential-stuff, or token-guess against, so they're
the only ones limited. 10/minute per IP is conservative enough that a real user retrying a
mistyped password a few times, or a page that double-submits a form, is never affected, while
still bounding an automated attacker to a few hundred guesses an hour per source IP.

In-memory storage (slowapi's default) — correct for the current single-instance Render
deployment (`render.yaml` has no `numInstances` override, i.e. it's 1): all requests hit the
same process, so one shared in-memory counter is accurate. If this ever moves to multiple
instances (horizontal scaling, blue/green with both serving traffic), in-memory storage would
under-count — each instance enforces the limit independently, so an attacker spread across N
instances effectively gets N times the limit. At that point this needs a shared backend (e.g.
Redis via slowapi's RedisStorage) so every instance enforces against the same counters; not
built now since it isn't needed yet — a real scope boundary, not an oversight.

Fails open, not closed, if the limiter backend itself errors (e.g. a future Redis outage):
slowapi's SlowAPIMiddleware only raises RateLimitExceeded when a limit is actually exceeded —
a storage backend error propagates as a normal exception caught by app.main's generic
exception handler, which logs it and returns a 500 rather than silently admitting every
request unlimited. For the in-memory backend used today this is a non-issue (no network call
that can fail), but it's the reason the generic exception handler is also what keeps a future
Redis blip from becoming a silent, unbounded brute-force window.
"""

from __future__ import annotations

import math
import time

from limits import parse
from slowapi import Limiter
from starlette.requests import Request

from app.core.client_ip import client_ip

# Keyed by the real client IP (app.core.client_ip), not slowapi's get_remote_address: behind
# Render's proxy that one returns the client-controlled leftmost X-Forwarded-For entry.
limiter = Limiter(key_func=client_ip)

# The one body every 429 carries (except the canary's bare 429): no limit, key or scope named.
TOO_MANY_REQUESTS_DETAIL = "Too many requests. Try again later."

AUTH_RATE_LIMIT = "10/minute"

# Per-API-key limit for POST /v1/analyze/email (see app.auth.api_keys.api_key_rate_limit_key).
# The Gmail add-on calls once per opened message, so 30/minute is far above a person reading
# mail, while bounding a leaked key to a fixed analysis rate (each call can run the LLM).
API_KEY_ANALYZE_RATE_LIMIT = "30/minute"
# Per-API-key limit for POST /v1/assistant (the Outlook add-in's chat). Separate bucket from
# analyze; each question can make one LLM call when the LLM is enabled.
API_KEY_ASSISTANT_RATE_LIMIT = "20/minute"

# Per-IP budget for requests to API-key routes that FAIL authentication (missing, malformed,
# unknown or revoked key). A valid key never touches this bucket, so a legitimate caller
# sharing an egress IP with an attacker (every Gmail add-on egresses from Google's shared
# pool) only ever meets its own per-key quota above.
FAILED_AUTH_RATE_LIMIT = "30/minute"
_FAILED_AUTH_ITEM = parse(FAILED_AUTH_RATE_LIMIT)


def retry_after_seconds(item, *identifiers: str) -> int:
    """Seconds until the window for (item, identifiers) resets; at least 1."""
    try:
        reset_at, _remaining = limiter.limiter.get_window_stats(item, *identifiers)
        return max(1, math.ceil(reset_at - time.time()))
    except Exception:  # noqa: BLE001 - a header value, never worth failing a response over
        return 60


def record_failed_auth(request: Request) -> int | None:
    """Count one failed API-key authentication against the caller's IP. Returns the
    Retry-After seconds when that IP is now over FAILED_AUTH_RATE_LIMIT, else None."""
    ip = client_ip(request)
    if limiter.limiter.hit(_FAILED_AUTH_ITEM, "failed-api-key-auth", ip):
        return None
    return retry_after_seconds(_FAILED_AUTH_ITEM, "failed-api-key-auth", ip)
