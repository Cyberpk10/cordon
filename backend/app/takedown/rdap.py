"""Registrar abuse-contact lookup over RDAP.

Only registries and registrars are contacted: the IANA bootstrap file names the TLD's registry
RDAP server, the registry's answer names the registrar (and usually its abuse contact), and if it
doesn't, its `related` link points at the registrar's own RDAP server. Nothing here resolves or
connects to the reported domain itself. https only, one attempt each, short timeouts, cached.
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass
from datetime import datetime

import httpx

from app.core.config import settings

log = logging.getLogger(__name__)

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
BOOTSTRAP_TTL = 24 * 3600
LOOKUP_TTL = 24 * 3600
_HEADERS = {"Accept": "application/rdap+json", "User-Agent": "Cordon-abuse-reporting/1.0"}

_lock = threading.Lock()
_bootstrap: tuple[float, dict[str, str]] | None = None
_cache: dict[str, tuple[float, "RdapResult"]] = {}


@dataclass(frozen=True)
class RdapResult:
    domain: str
    registrar: str | None = None
    abuse_email: str | None = None
    registered_at: datetime | None = None
    error: str | None = None  # no_rdap_server | not_registered | lookup_failed (not cached)


def reset() -> None:
    global _bootstrap
    with _lock:
        _bootstrap = None
        _cache.clear()


NOT_FOUND: dict = {}


def _get(url: str) -> dict | None:
    """The JSON object, NOT_FOUND on a 404 (a definite answer), or None on any failure."""
    if not url.startswith("https://"):
        return None
    try:
        r = httpx.get(url, headers=_HEADERS, timeout=settings.rdap_timeout_seconds, follow_redirects=True)
    except httpx.HTTPError as exc:
        log.info("RDAP request failed: %s", exc.__class__.__name__)
        return None
    if r.status_code == 404:
        return NOT_FOUND
    if r.status_code != 200:
        return None
    try:
        data = r.json()
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def parse_bootstrap(data: dict) -> dict[str, str]:
    out: dict[str, str] = {}
    for service in data.get("services") or []:
        if not isinstance(service, list) or len(service) < 2:
            continue
        tlds, urls = service[0], service[1]
        base = next((u for u in urls if isinstance(u, str) and u.startswith("https://")), None)
        if base:
            for tld in tlds:
                out[str(tld).lower()] = base if base.endswith("/") else base + "/"
    return out


def _server_for(domain: str) -> str | None:
    global _bootstrap
    with _lock:
        boot = _bootstrap
    if boot is None or time.time() - boot[0] > BOOTSTRAP_TTL:
        data = _get(BOOTSTRAP_URL)
        if not data:
            return None
        boot = (time.time(), parse_bootstrap(data))
        with _lock:
            _bootstrap = boot
    labels = domain.lower().split(".")
    for i in range(len(labels)):
        base = boot[1].get(".".join(labels[i:]))
        if base:
            return base
    return None


def _vcard_value(entity: dict, field: str) -> str | None:
    card = entity.get("vcardArray")
    if not (isinstance(card, list) and len(card) == 2 and isinstance(card[1], list)):
        return None
    for prop in card[1]:
        if isinstance(prop, list) and len(prop) >= 4 and prop[0] == field and isinstance(prop[3], str):
            return prop[3].strip() or None
    return None


def _roles(entity: dict) -> set[str]:
    return {str(r).lower() for r in entity.get("roles") or []}


def find_registrar(data: dict) -> dict | None:
    return next((e for e in data.get("entities") or [] if isinstance(e, dict) and "registrar" in _roles(e)), None)


def find_abuse_email(data: dict) -> str | None:
    """The registrar's abuse contact: an `abuse` entity nested under the registrar entity, else a
    top-level `abuse` entity (registrar RDAP servers put it there)."""
    registrar = find_registrar(data)
    pools = ([registrar.get("entities") or []] if registrar else []) + [data.get("entities") or []]
    for pool in pools:
        for e in pool:
            if isinstance(e, dict) and "abuse" in _roles(e):
                email = _vcard_value(e, "email")
                if email and "@" in email:
                    return email.lower()
    return None


def registration_date(data: dict) -> datetime | None:
    for ev in data.get("events") or []:
        if isinstance(ev, dict) and ev.get("eventAction") == "registration" and ev.get("eventDate"):
            try:
                return datetime.fromisoformat(str(ev["eventDate"]).replace("Z", "+00:00"))
            except ValueError:
                return None
    return None


def _related(data: dict) -> str | None:
    for link in data.get("links") or []:
        if isinstance(link, dict) and link.get("rel") == "related" and str(link.get("href", "")).startswith("https://") \
                and "rdap" in str(link.get("type", "application/rdap+json")):
            return link["href"]
    return None


def lookup(domain: str) -> RdapResult:
    domain = domain.lower().strip(".")
    now = time.time()
    with _lock:
        hit = _cache.get(domain)
    if hit and now - hit[0] < LOOKUP_TTL:
        return hit[1]
    result = _lookup(domain)
    if result.error != "lookup_failed":
        with _lock:
            _cache[domain] = (now, result)
    return result


def _lookup(domain: str) -> RdapResult:
    base = _server_for(domain)
    if base is None:
        return RdapResult(domain, error="no_rdap_server" if _bootstrap else "lookup_failed")
    data = _get(f"{base}domain/{domain}")
    if data is None:
        return RdapResult(domain, error="lookup_failed")
    if data is NOT_FOUND:
        return RdapResult(domain, error="not_registered")
    registrar = find_registrar(data)
    name = _vcard_value(registrar, "fn") if registrar else None
    abuse = find_abuse_email(data)
    if abuse is None:
        related = _related(data)
        if related:
            reg_data = _get(related)
            if reg_data and reg_data is not NOT_FOUND:
                abuse = find_abuse_email(reg_data)
                if name is None and (r2 := find_registrar(reg_data)):
                    name = _vcard_value(r2, "fn")
    return RdapResult(domain, registrar=name, abuse_email=abuse, registered_at=registration_date(data))
