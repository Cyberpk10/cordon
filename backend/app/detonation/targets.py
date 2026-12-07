"""What to detonate for a case. Pure: no DB, no network."""

from __future__ import annotations

import base64
import re

from app.indicators.domain_utils import SHARED_LINK_HOSTS, normalize_href, registrable_domain

_HTTP_RE = re.compile(r"^https?://[^\s/?#]+", re.IGNORECASE)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def normalize_url(href: str | None) -> str | None:
    """Cache key for a URL: http(s) only, lowercase scheme+host, no fragment, at most 2000 chars."""
    h = (href or "").strip()
    if not _HTTP_RE.match(h) or any(c in h for c in "\r\n\t "):
        return None
    h = normalize_href(h.split("#", 1)[0])
    return h[:2000] if _HTTP_RE.match(h) else None


def host_of(url: str) -> str:
    m = re.match(r"^[a-z]+://(?:[^@/?#]*@)?([^/?#:]+)", url, re.IGNORECASE)
    return (m.group(1) if m else "").lower()


def _shared(host: str) -> bool:
    labels = host.split(".")
    return any(".".join(labels[i:]) in SHARED_LINK_HOSTS for i in range(len(labels) - 1))


def select_urls(hrefs: list[str], *, from_domain: str | None, verdict: str, limit: int) -> list[str]:
    """Up to `limit` normalized URLs worth a scan. A link to the sender's own domain is skipped on
    a suspicious case (usually the sender's own site) but kept on a malicious one; links to shared
    hosts (shorteners, file hosting) are always kept, since that's where payloads hide."""
    own = registrable_domain(from_domain.lower()) if from_domain else None
    out: list[str] = []
    for href in hrefs:
        url = normalize_url(href)
        if not url or url in out:
            continue
        host = host_of(url)
        if verdict != "malicious" and own and registrable_domain(host) == own and not _shared(host):
            continue
        out.append(url)
        if len(out) >= limit:
            break
    return out


def valid_sha256(value: str | None) -> bool:
    return bool(value) and bool(_SHA256_RE.match(value))


def vt_url_id(url: str) -> str:
    """VirusTotal's URL identifier: unpadded base64url of the URL."""
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
