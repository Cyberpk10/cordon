"""The caller's IP address, for rate limiting, audit logs and canary records.

Why this exists: the container runs uvicorn with --forwarded-allow-ips='*' (needed so
X-Forwarded-Proto is honored behind Render's proxy). In that mode uvicorn rewrites
`request.client` to the FIRST X-Forwarded-For entry, which is whatever the client typed, so
a caller could pick any IP per request and sidestep every per-IP limit.

A trusted proxy APPENDS the address it saw to X-Forwarded-For. So the only reliable entry is
the one at position `settings.trusted_proxy_hops` counted from the right. Anything left of it
is client-supplied and ignored. With no X-Forwarded-For at all (local dev, tests), fall back to
the socket peer.
"""

from __future__ import annotations

from starlette.requests import Request

from app.core.config import settings


def client_ip(request: Request) -> str | None:
    header = request.headers.get("x-forwarded-for")
    if header:
        hops = [h.strip() for h in header.split(",") if h.strip()]
        if hops:
            index = max(0, len(hops) - settings.trusted_proxy_hops)
            return hops[index]
    return request.client.host if request.client else None


def client_ip_key(request: Request) -> str:
    """slowapi key function."""
    return client_ip(request) or "unknown"
