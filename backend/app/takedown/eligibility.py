"""Who and what may be reported. Pure: no DB, no network.

A case is *confirmed* only when its rules score alone (no LLM, no detonation points) is in the
malicious band and D4's deterministic confidence meets the account threshold. Within a confirmed
case, each URL still needs its own evidence (a basis): a malicious email routinely links to real
sites too (logos, unsubscribe pages, the brand it imitates), and those must never be reported.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta

from app.detonation.targets import host_of, normalize_url
from app.indicators.domain_utils import SHARED_LINK_HOSTS, is_ip_literal_host, registrable_domain
from app.scoring.risk_engine import SUSPICIOUS_MAX

REPORTERS = ("phishtank", "google_webrisk", "apwg", "registrar")
REPORTER_LABELS = {
    "phishtank": "PhishTank",
    "google_webrisk": "Google Web Risk (Safe Browsing)",
    "apwg": "APWG",
    "registrar": "Registrar abuse desk",
}
CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}
THRESHOLDS = ("high", "medium")

BASIS_DETONATION = "detonation_malicious"
BASIS_THREAT_INTEL = "threat_intel_url"
BASIS_LOOKALIKE = "lookalike_domain"
BASIS_LABELS = {
    BASIS_DETONATION: "A URL scanner rated this exact URL malicious",
    BASIS_THREAT_INTEL: "This exact URL is on a known-phishing feed",
    BASIS_LOOKALIKE: "The domain imitates a known brand",
}
LOOKALIKE_IDS = frozenset({"LOOKALIKE_DOMAIN", "PUNYCODE_IDN_DOMAIN"})
_DOMAIN_EVIDENCE_RE = re.compile(r"^Domain:\s*(\S+)$")

# Shown with every report: the framework context of reporting to external bodies.
CONTROL_CONTEXT = (
    "NIST CSF RS.CO-03 (information shared with designated external stakeholders)",
    "ISO/IEC 27001 A.5.5 / A.5.6 (contact with authorities and special interest groups)",
    "SOC 2 CC7.4 (incident response, including external communication)",
)


def rules_score(score: int | None, llm_intent_risk: int | None, detonation_points: int | None) -> int:
    return int(score or 0) - int(llm_intent_risk or 0) - int(detonation_points or 0)


def confirmed(*, verdict: str, rules: int, confidence_level: str | None, threshold: str) -> tuple[bool, str]:
    """(ok, reason). Never true for suspicious/safe, an LLM- or scanner-reached malicious, or a
    confidence below the threshold."""
    if verdict != "malicious":
        return False, f"verdict is {verdict}, not malicious"
    if rules <= SUSPICIOUS_MAX:
        return False, "the rules alone don't reach malicious (LLM or scanner points did)"
    need = CONFIDENCE_RANK.get(threshold if threshold in THRESHOLDS else "high", 2)
    have = CONFIDENCE_RANK.get(confidence_level or "low", 0)
    if have < need:
        return False, f"confidence is {confidence_level or 'unknown'}, below the {threshold} threshold"
    return True, "confirmed"


def _shared(host: str) -> bool:
    labels = host.split(".")
    return any(".".join(labels[i:]) in SHARED_LINK_HOSTS for i in range(len(labels) - 1))


def exclusion_reason(url: str, excluded_domains: frozenset[str]) -> str | None:
    host = host_of(url)
    if not host:
        return "no host"
    if _shared(host):
        return "shared host (shortener / file hosting); one URL there is not the host's fault"
    domain = host if is_ip_literal_host(host) else registrable_domain(host)
    if domain in excluded_domains or host in excluded_domains:
        return "your own or a free-mail domain"
    return None


def candidate_urls(hrefs: list[str], excluded_domains: frozenset[str]) -> tuple[list[str], list[tuple[str, str]]]:
    """(candidates, excluded[(url, reason)]); http(s) only, normalized, deduped, in order."""
    out: list[str] = []
    excluded: list[tuple[str, str]] = []
    for href in hrefs:
        url = normalize_url(href)
        if url is None or url in out or any(u == url for u, _ in excluded):
            continue
        why = exclusion_reason(url, excluded_domains)
        if why:
            excluded.append((url, why))
        else:
            out.append(url)
    return out, excluded


def domain_of(url: str) -> str | None:
    host = host_of(url)
    if not host or is_ip_literal_host(host):
        return None
    return registrable_domain(host)


def lookalike_domains(indicators: list[dict]) -> frozenset[str]:
    """Registrable domains named by a LOOKALIKE_* finding ("Domain: x" evidence lines)."""
    out: set[str] = set()
    for ind in indicators or []:
        if ind.get("id") not in LOOKALIKE_IDS:
            continue
        for line in ind.get("evidence") or []:
            m = _DOMAIN_EVIDENCE_RE.match(str(line).strip())
            if m:
                out.add(registrable_domain(m.group(1).lower().rstrip(".")))
    return frozenset(out)


def basis_for(url: str, *, detonation_verdicts: dict[str, str], intel_url_hit: bool,
              lookalikes: frozenset[str]) -> list[str]:
    """Independent reasons to believe this exact URL is phishing. Empty → not reportable."""
    basis: list[str] = []
    if detonation_verdicts.get(url) == "malicious":
        basis.append(BASIS_DETONATION)
    if intel_url_hit:
        basis.append(BASIS_THREAT_INTEL)
    d = domain_of(url)
    if d and d in lookalikes:
        basis.append(BASIS_LOOKALIKE)
    return basis


def registrar_allowed(basis: list[str], registered_at: datetime | None, now: datetime,
                      max_age_days: int) -> tuple[bool, str]:
    """Registrar complaints only for domains that look attacker-registered: a brand look-alike,
    or a domain registered recently. An established domain is more likely a compromised site."""
    if BASIS_LOOKALIKE in basis:
        return True, "look-alike domain"
    if registered_at is not None and now - registered_at <= timedelta(days=max_age_days):
        return True, f"registered {(now - registered_at).days} days ago"
    if registered_at is None:
        return False, "registration date unknown and not a look-alike; likely not attacker-registered"
    return False, "established domain (likely a compromised site, not attacker-registered)"
