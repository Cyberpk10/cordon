"""VirusTotal v3 client. URLs: look up what VT already knows; submit only when VT_SUBMIT_URLS is on
(VT shares submissions with its community). Files: hash lookup only, never an upload; when the
file is known, VT's own sandbox behavior summary is read too. Never raises (see outcome.py).

The free public API isn't licensed for commercial products: production needs a premium key."""

from __future__ import annotations

import httpx

from app.core.config import settings
from app.detonation.outcome import Outcome, error, from_status_code
from app.detonation.targets import vt_url_id
from app.indicators.detonation import VT_MALICIOUS_ENGINES

API = "https://www.virustotal.com/api/v3"
TIMEOUT = httpx.Timeout(15.0)


def _headers() -> dict[str, str]:
    return {"x-apikey": settings.virustotal_api_key, "accept": "application/json"}


def _verdict(stats: dict) -> tuple[str, int]:
    mal = int(stats.get("malicious") or 0)
    sus = int(stats.get("suspicious") or 0)
    if mal >= VT_MALICIOUS_ENGINES:
        return "malicious", mal
    if mal or sus:
        return "suspicious", mal
    if int(stats.get("harmless") or 0) or int(stats.get("undetected") or 0):
        return "clean", 0
    return "unknown", 0


def _get(path: str) -> httpx.Response | Outcome:
    try:
        return httpx.get(f"{API}{path}", headers=_headers(), timeout=TIMEOUT, follow_redirects=False)
    except httpx.HTTPError as exc:
        return error(f"VirusTotal request failed: {type(exc).__name__}")


def _from_object(attrs: dict, *, report_ref: str) -> Outcome:
    verdict, mal = _verdict(attrs.get("last_analysis_stats") or {})
    cats: list[str] = []
    for c in (attrs.get("categories") or {}).values():
        c = str(c)[:40]
        if c not in cats:
            cats.append(c)
    label = (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label")
    if label:
        cats.insert(0, str(label)[:60])
    return Outcome(status="complete", verdict=verdict, detections=mal, categories=cats[:8], report_ref=report_ref)


def lookup_url(url: str) -> Outcome:
    uid = vt_url_id(url)
    r = _get(f"/urls/{uid}")
    if isinstance(r, Outcome):
        return r
    if r.status_code == 404:
        return Outcome(status="not_found")
    if r.status_code != 200:
        return from_status_code(r.status_code)
    try:
        attrs = r.json()["data"]["attributes"]
    except (ValueError, KeyError, TypeError):
        return error("VirusTotal URL report: malformed response")
    return _from_object(attrs, report_ref=f"https://www.virustotal.com/gui/url/{uid}")


def submit_url(url: str) -> Outcome:
    try:
        r = httpx.post(f"{API}/urls", headers=_headers(), data={"url": url}, timeout=TIMEOUT, follow_redirects=False)
    except httpx.HTTPError as exc:
        return error(f"VirusTotal submit failed: {type(exc).__name__}")
    if r.status_code != 200:
        return from_status_code(r.status_code)
    try:
        return Outcome(status="pending", provider_ref=str(r.json()["data"]["id"]))
    except (ValueError, KeyError, TypeError):
        return error("VirusTotal submit: malformed response")


def poll_analysis(analysis_id: str, url: str) -> Outcome:
    r = _get(f"/analyses/{analysis_id}")
    if isinstance(r, Outcome):
        return r
    if r.status_code != 200:
        return from_status_code(r.status_code)
    try:
        attrs = r.json()["data"]["attributes"]
    except (ValueError, KeyError, TypeError):
        return error("VirusTotal analysis: malformed response")
    if attrs.get("status") != "completed":
        return Outcome(status="pending", provider_ref=analysis_id)
    verdict, mal = _verdict(attrs.get("stats") or {})
    return Outcome(status="complete", verdict=verdict, detections=mal, provider_ref=analysis_id,
                   report_ref=f"https://www.virustotal.com/gui/url/{vt_url_id(url)}")


def lookup_file(sha256: str) -> Outcome:
    r = _get(f"/files/{sha256}")
    if isinstance(r, Outcome):
        return r
    if r.status_code == 404:
        return Outcome(status="complete", verdict="unknown", reason="hash not known to VirusTotal")
    if r.status_code != 200:
        return from_status_code(r.status_code)
    try:
        attrs = r.json()["data"]["attributes"]
    except (ValueError, KeyError, TypeError):
        return error("VirusTotal file report: malformed response")
    return _from_object(attrs, report_ref=f"https://www.virustotal.com/gui/file/{sha256}")


def behaviour(sha256: str) -> list[str]:
    """Highlights from VT's own sandboxes for a known file ([] on any failure)."""
    r = _get(f"/files/{sha256}/behaviour_summary")
    if isinstance(r, Outcome) or r.status_code != 200:
        return []
    try:
        d = r.json().get("data") or {}
    except ValueError:
        return []
    out: list[str] = []

    def add(prefix: str, items, key=None, n=3):
        for it in (items or [])[:n]:
            v = it.get(key) if (key and isinstance(it, dict)) else it
            if v:
                out.append(f"{prefix}: {str(v)[:120]}")

    add("Starts process", d.get("processes_created"))
    add("Looks up", d.get("dns_lookups"), "hostname")
    add("Connects to", d.get("ip_traffic"), "destination_ip")
    add("Drops file", d.get("files_dropped"), "path", 2)
    for t in (d.get("tags") or [])[:4]:
        out.append(f"Tag: {str(t)[:40]}")
    return out[:12]
