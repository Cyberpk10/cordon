"""The real client IP for rate limiting, resistant to a spoofed X-Forwarded-For.

Production runs uvicorn with --proxy-headers --forwarded-allow-ips='*' (docker-entrypoint.sh),
which sets request.client.host from the LEFTMOST X-Forwarded-For entry: a value the client
writes itself. Keying a limiter on it lets an attacker rotate that header and get a fresh
bucket per request (verified against production before this module existed).

Resolution order:
1. CF-Connecting-IP. Render's edge is Cloudflare, which sets this header to the connecting
   address and overwrites any value the client sent.
2. The RIGHTMOST X-Forwarded-For entry, i.e. the one appended by the nearest proxy, never
   the client's own entries.
3. The socket peer (local dev and tests, where there is no proxy).

Every candidate must parse as an IP address; anything else is skipped, so a garbage header
can't become its own bucket.
"""

from __future__ import annotations

import ipaddress

from starlette.requests import Request

UNKNOWN = "unknown"


def _valid_ip(value: str | None) -> str | None:
    if not value:
        return None
    candidate = value.strip()
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def client_ip(request: Request) -> str:
    cf = _valid_ip(request.headers.get("cf-connecting-ip"))
    if cf:
        return cf
    xff = request.headers.get("x-forwarded-for")
    if xff:
        last = _valid_ip(xff.split(",")[-1])
        if last:
            return last
    peer = request.client.host if request.client else None
    return _valid_ip(peer) or peer or UNKNOWN
