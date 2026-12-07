"""Interstitial link tokens. A link a person may need to reach is never handed out raw: it's shown
defanged, with an interstitial URL (GET /r/{token}) that renders a warning page and redirects only
after an explicit "I understand, continue" click (a POST, so link scanners and prefetchers that
follow GETs never reach the destination).

A token maps to one stored http(s) URL for one account, is stable per (account, URL), and expires
after LINK_TOKEN_TTL_DAYS (minting again renews it)."""

from __future__ import annotations

import hashlib
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.defang import defang_url
from app.db.models import LinkToken
from app.detonation.targets import host_of, normalize_url


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def interstitial_url(token: str) -> str:
    return f"{settings.public_api_base_url}/r/{token}"


def mint(db: Session, account_id: uuid.UUID, href: str, case_id: uuid.UUID | None = None) -> LinkToken | None:
    """The (possibly existing) token for this account+URL, or None for a non-http(s) link."""
    url = normalize_url(href)
    if url is None:
        return None
    url_hash = hashlib.sha256(url.encode("utf-8")).hexdigest()
    now = datetime.now(timezone.utc)
    expires = now + timedelta(days=settings.link_token_ttl_days)
    row = db.query(LinkToken).filter(LinkToken.account_id == account_id, LinkToken.url_hash == url_hash).first()
    if row is not None:
        if _aware(row.expires_at) - now < timedelta(days=settings.link_token_ttl_days / 2):
            row.expires_at = expires
        return row
    row = LinkToken(account_id=account_id, case_id=case_id, token=secrets.token_urlsafe(16), url=url,
                    url_hash=url_hash, expires_at=expires)
    try:
        with db.begin_nested():
            db.add(row)
    except IntegrityError:
        return db.query(LinkToken).filter(LinkToken.account_id == account_id, LinkToken.url_hash == url_hash).first()
    return row


def resolve(db: Session, token: str) -> LinkToken | None:
    if not token or len(token) > 64:
        return None
    row = db.query(LinkToken).filter(LinkToken.token == token).first()
    if row is None or _aware(row.expires_at) < datetime.now(timezone.utc):
        return None
    return row


def link_views(db: Session, account_id: uuid.UUID, hrefs: list[str], case_id: uuid.UUID | None = None,
               limit: int = 20) -> list[dict]:
    """[{defanged, domain, interstitial_url, key}] for display. `key` is the normalized URL (the
    detonation cache key); it's defanged on output like every other string."""
    out: list[dict] = []
    seen: set[str] = set()
    for href in hrefs:
        url = normalize_url(href)
        if url is None or url in seen:
            continue
        seen.add(url)
        tok = mint(db, account_id, url, case_id)
        out.append({
            "defanged": defang_url(url),
            "domain": defang_url(host_of(url)),
            "interstitial_url": interstitial_url(tok.token) if tok else None,
            "key": url,
        })
        if len(out) >= limit:
            break
    return out
