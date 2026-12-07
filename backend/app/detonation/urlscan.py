"""urlscan.io client. The scan runs on urlscan's infrastructure: Cordon only submits the URL and
reads back the verdict and screenshot. Never raises (see outcome.py)."""

from __future__ import annotations

import logging

import httpx

from app.core.config import settings
from app.detonation.outcome import Outcome, error, from_status_code

logger = logging.getLogger(__name__)

API = "https://urlscan.io/api/v1"
TIMEOUT = httpx.Timeout(15.0)
MAX_SCREENSHOT_BYTES = 4 * 1024 * 1024


def _headers() -> dict[str, str]:
    return {"API-Key": settings.urlscan_api_key, "Content-Type": "application/json"}


def _visibility() -> str:
    v = (settings.urlscan_visibility or "unlisted").lower()
    return v if v in {"public", "unlisted", "private"} else "unlisted"


def submit(url: str) -> Outcome:
    try:
        r = httpx.post(f"{API}/scan/", headers=_headers(), json={"url": url, "visibility": _visibility()},
                       timeout=TIMEOUT, follow_redirects=False)
    except httpx.HTTPError as exc:
        return error(f"urlscan submit failed: {type(exc).__name__}")
    if r.status_code == 400:
        # urlscan refuses some targets (unresolvable host, blocklisted domain): nothing to learn.
        try:
            msg = str(r.json().get("message") or "refused")
        except ValueError:
            msg = "refused"
        return Outcome(status="complete", verdict="unknown", reason=f"urlscan refused: {msg}"[:200])
    if r.status_code != 200:
        return from_status_code(r.status_code)
    try:
        scan_id = str(r.json()["uuid"])
    except (ValueError, KeyError, TypeError):
        return error("urlscan submit: malformed response")
    return Outcome(status="pending", provider_ref=scan_id)


def _verdict(overall: dict) -> str:
    if overall.get("malicious"):
        return "malicious"
    score = overall.get("score") or 0
    if isinstance(score, (int, float)) and score >= 50:
        return "suspicious"
    if overall.get("categories") and isinstance(score, (int, float)) and score > 0:
        return "suspicious"
    return "clean"


def poll(scan_id: str) -> Outcome:
    try:
        r = httpx.get(f"{API}/result/{scan_id}/", headers=_headers(), timeout=TIMEOUT, follow_redirects=False)
    except httpx.HTTPError as exc:
        return error(f"urlscan poll failed: {type(exc).__name__}")
    if r.status_code == 404:
        return Outcome(status="pending", provider_ref=scan_id)
    if r.status_code != 200:
        return from_status_code(r.status_code)
    try:
        body = r.json()
        overall = (body.get("verdicts") or {}).get("overall") or {}
        cats = [str(c)[:40] for c in (overall.get("categories") or [])][:8]
        brands = [str(b.get("name") if isinstance(b, dict) else b)[:40] for b in (overall.get("brands") or [])][:4]
    except (ValueError, AttributeError, TypeError):
        return error("urlscan result: malformed response")
    return Outcome(
        status="complete",
        verdict=_verdict(overall),
        categories=cats + [f"impersonates {b}" for b in brands],
        report_ref=f"https://urlscan.io/result/{scan_id}/",
        provider_ref=scan_id,
    )


def screenshot(scan_id: str) -> bytes | None:
    try:
        r = httpx.get(f"https://urlscan.io/screenshots/{scan_id}.png", headers=_headers(),
                      timeout=TIMEOUT, follow_redirects=False)
    except httpx.HTTPError:
        return None
    if r.status_code != 200 or not r.content.startswith(b"\x89PNG") or len(r.content) > MAX_SCREENSHOT_BYTES:
        return None
    return r.content
