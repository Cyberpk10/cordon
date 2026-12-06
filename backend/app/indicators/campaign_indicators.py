"""Campaign indicators for D7 clawback/retro-hunt, and the Gmail search predicates built from
them. Pure: no DB, no network. Not a scoring rule (not registered in engine._RULES).

Indicators are the stable, structured facts two messages of one phishing campaign share:
sender address, sender domain, a subject fingerprint, URLs, URL domains and attachment
SHA-256s. They are computed from a Case's own fields and its artifacts (written at analysis
time), never from free text passed in by a client.

Predicates are Gmail search criteria the add-on runs to FIND candidates. They are never a
move: every candidate still goes through /v1/remediation/inbound, its own gate, and its own
signed single-message directive. Because a predicate is spliced into a Gmail query, each one
is built only from a conservative character set and must match PREDICATE_RE exactly, so a
hostile sender address, subject or filename can't smuggle in an operator (OR, in:anywhere,
braces, a closing quote) that would widen the search.
"""

from __future__ import annotations

import hashlib
import re

from app.indicators.domain_utils import SHARED_LINK_HOSTS, is_ip_literal_host, normalize_href, registrable_domain
from app.investigation.artifacts import normalize_subject, safe_attachment_name

KINDS = ("from_addr", "sender_domain", "subject_fp", "url", "url_domain", "attachment_sha256")
MAX_URLS = 20
MAX_PREDICATES = 5

_ADDR_RE = re.compile(r"^[a-z0-9._%+-]{1,64}@([a-z0-9-]{1,63}\.)+[a-z]{2,24}$")
_DOMAIN_RE = re.compile(r"^([a-z0-9-]{1,63}\.)+[a-z]{2,24}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_WORD_RE = re.compile(r"[a-z]{3,20}")
_REPLY_PREFIX_RE = re.compile(r"^\s*((re|fw|fwd|aw|wg|sv|tr)\s*(\[\d+\])?\s*:\s*)+", re.IGNORECASE)
# Words too common to narrow a search on their own.
_STOPWORDS = frozenset({
    "the", "and", "for", "you", "your", "our", "are", "with", "from", "this", "that", "has",
    "have", "was", "will", "not", "now", "new", "please", "dear", "hello", "notice", "update",
    "message", "email", "mail", "info", "information", "regarding",
})

# Exactly the forms the builder emits; the add-on applies the same check before searching.
PREDICATE_RE = re.compile(
    r'^(?:from:"[a-z0-9._%+-]{1,64}@(?:[a-z0-9-]{1,63}\.)+[a-z]{2,24}"'
    r'|from:(?:[a-z0-9-]{1,63}\.)+[a-z]{2,24}'
    r'|subject:\((?:[a-z]{3,20} ){2,5}[a-z]{3,20}\)'
    r'|"(?:[a-z0-9-]{1,63}\.)+[a-z]{2,24}"'
    r'|filename:"[A-Za-z0-9._-]{3,100}")$'
)


def _clean_addr(addr: str | None) -> str | None:
    a = (addr or "").strip().lower()
    return a if _ADDR_RE.match(a) else None


def _clean_domain(domain: str | None) -> str | None:
    d = (domain or "").strip().lower().strip(".")
    return d if _DOMAIN_RE.match(d) else None


def subject_fingerprint(subject: str | None) -> str | None:
    norm = normalize_subject(subject)
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:32] if len(norm) >= 6 else None


def extract(*, from_addr: str | None, subject: str | None, artifacts: dict | None) -> list[tuple[str, str]]:
    """(kind, value) pairs for one malicious message, normalized and deduplicated."""
    art = artifacts or {}
    out: list[tuple[str, str]] = []

    def add(kind: str, value: str | None) -> None:
        if value and (kind, value) not in out:
            out.append((kind, value))

    addr = _clean_addr(from_addr)
    add("from_addr", addr)
    if addr:
        add("sender_domain", registrable_domain(addr.split("@", 1)[1]))
    add("subject_fp", subject_fingerprint(subject))
    for href in (art.get("link_hrefs") or [])[:MAX_URLS]:
        if isinstance(href, str) and href.lower().startswith(("http://", "https://")):
            add("url", normalize_href(href)[:500])
    for d in art.get("link_domains") or []:
        add("url_domain", _clean_domain(d if isinstance(d, str) else None))
    for h in art.get("attachment_sha256s") or []:
        add("attachment_sha256", h if isinstance(h, str) and _SHA256_RE.match(h) else None)
    return out


def subject_words(subject: str | None) -> list[str]:
    """3-6 distinctive lowercase letter-only words from the subject, in order; [] if too few."""
    text = _REPLY_PREFIX_RE.sub("", subject or "").lower()
    words: list[str] = []
    for w in _WORD_RE.findall(text):
        if w not in _STOPWORDS and w not in words:
            words.append(w)
    return words[:6] if len(words) >= 3 else []


def _shared(domain: str) -> bool:
    labels = domain.split(".")
    return any(".".join(labels[i:]) in SHARED_LINK_HOSTS for i in range(len(labels) - 1))


def build_predicates(
    *,
    from_addr: str | None = None,
    sender_domain: str | None = None,
    subject: str | None = None,
    url_domains: list[str] | None = None,
    attachment_names: list[str] | None = None,
    excluded_domains: frozenset[str] = frozenset(),
    excluded_addresses: frozenset[str] = frozenset(),
) -> list[dict]:
    """[{kind, query}] — at most MAX_PREDICATES, each matching PREDICATE_RE.

    `excluded_domains` holds domains that must never become a whole-domain predicate: free-mail
    providers, the account's own domains and the mailbox's own domain (a predicate on those
    would sweep ordinary mail; the gate would still stop every move, but it wastes the budget).
    """
    excluded = {d.lower() for d in excluded_domains}
    preds: list[dict] = []

    def add(kind: str, query: str) -> None:
        if len(preds) < MAX_PREDICATES and PREDICATE_RE.match(query) and all(p["query"] != query for p in preds):
            preds.append({"kind": kind, "query": query})

    addr = _clean_addr(from_addr)
    if addr and addr in {a.lower() for a in excluded_addresses}:
        addr = None  # e.g. the owner's own address, spoofed: never sweep the owner's own mail
    if addr:
        add("from_addr", f'from:"{addr}"')
    dom = _clean_domain(sender_domain or (addr.split("@", 1)[1] if addr else None))
    if dom:
        dom = registrable_domain(dom)
        if dom not in excluded and not _shared(dom):
            add("sender_domain", f"from:{dom}")
    words = subject_words(subject)
    if words:
        add("subject", "subject:(" + " ".join(words) + ")")
    for d in url_domains or []:
        d = _clean_domain(d)
        if d and not is_ip_literal_host(d) and d not in excluded and not _shared(d):
            add("url_domain", f'"{d}"')
    for n in attachment_names or []:
        n = safe_attachment_name(n)
        if n:
            add("attachment_name", f'filename:"{n}"')
    return preds


def predicates_for_indicator(kind: str, value: str, *, excluded_domains: frozenset[str] = frozenset(),
                             excluded_addresses: frozenset[str] = frozenset()) -> list[dict]:
    """Predicates for one known-bad indicator (retro-hunt). Kinds Gmail can't search for
    (subject_fp, attachment_sha256, a full url) yield [] unless they reduce to a domain."""
    v = (value or "").strip().lower()
    if kind == "from_addr":
        return build_predicates(from_addr=v, excluded_domains=excluded_domains,
                                excluded_addresses=excluded_addresses)[:1]
    if kind == "sender_domain":
        return build_predicates(sender_domain=v, excluded_domains=excluded_domains)
    if kind == "url_domain":
        return build_predicates(url_domains=[v], excluded_domains=excluded_domains)
    if kind == "url":
        m = re.match(r"^[a-z][a-z0-9+.-]*://([^/?#:]+)", v)
        return build_predicates(url_domains=[m.group(1)] if m else [], excluded_domains=excluded_domains)
    return []
