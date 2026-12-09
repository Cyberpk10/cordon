"""Google Web Risk Submission API (projects.uris.submit): the automatable route into Google's
Safe Browsing lists. Access is granted by Google per Cloud project; there is no open report API
(the public report form has a CAPTCHA, which Cordon never bypasses).

Auth is a service-account JWT exchanged for an OAuth token (cached until shortly before expiry).
Never raises."""

from __future__ import annotations

import json
import threading
import time

import httpx
import jwt

from app.core.config import settings
from app.takedown.reporters.email_reporter import SendResult

SCOPE = "https://www.googleapis.com/auth/cloud-platform"
SUBMIT_URL = "https://webrisk.googleapis.com/v1/projects/{project}/uris:submit"

_lock = threading.Lock()
_token: tuple[float, str] | None = None


def _credentials() -> dict | None:
    try:
        creds = json.loads(settings.google_webrisk_credentials_json or "")
    except ValueError:
        return None
    if not isinstance(creds, dict) or not creds.get("client_email") or not creds.get("private_key"):
        return None
    return creds


def configured() -> bool:
    return bool(settings.google_webrisk_project_id and _credentials())


def reset() -> None:
    global _token
    with _lock:
        _token = None


def _access_token(creds: dict) -> str | None:
    global _token
    with _lock:
        if _token and _token[0] > time.time() + 60:
            return _token[1]
    token_uri = creds.get("token_uri") or "https://oauth2.googleapis.com/token"
    now = int(time.time())
    try:
        assertion = jwt.encode({"iss": creds["client_email"], "scope": SCOPE, "aud": token_uri,
                                "iat": now, "exp": now + 3600}, creds["private_key"], algorithm="RS256")
        r = httpx.post(token_uri, data={"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                                        "assertion": assertion}, timeout=15)
    except (httpx.HTTPError, ValueError, TypeError, jwt.PyJWTError):
        return None
    if r.status_code != 200:
        return None
    try:
        body = r.json()
        tok = str(body["access_token"])
        ttl = int(body.get("expires_in", 3600))
    except (ValueError, KeyError, TypeError):
        return None
    with _lock:
        _token = (time.time() + ttl, tok)
    return tok


def submit(body: dict) -> SendResult:
    creds = _credentials()
    if creds is None:
        return SendResult(False, "webrisk: credentials invalid")
    tok = _access_token(creds)
    if tok is None:
        return SendResult(False, "webrisk: could not obtain an access token")
    try:
        r = httpx.post(SUBMIT_URL.format(project=settings.google_webrisk_project_id), json=body,
                       headers={"Authorization": f"Bearer {tok}"}, timeout=15)
    except httpx.HTTPError as exc:
        return SendResult(False, f"webrisk: {exc.__class__.__name__}")
    if r.status_code >= 300:
        return SendResult(False, f"webrisk: HTTP {r.status_code}")
    try:
        name = str(r.json().get("name") or "accepted")
    except ValueError:
        name = "accepted"
    return SendResult(True, name)
