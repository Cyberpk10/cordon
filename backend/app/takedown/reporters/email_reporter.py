"""Email reports (APWG, PhishTank's per-account reporting address, registrar abuse desks), sent
through the same Mailgun account Cordon already uses. One recipient per message; never raises."""

from __future__ import annotations

import logging
from dataclasses import dataclass

import httpx

from app.core.config import settings

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class SendResult:
    ok: bool
    response: str  # Mailgun message id, or the error


def configured() -> bool:
    return bool(settings.mailgun_api_key and "@" in settings.takedown_from_address and settings.takedown_reply_to)


def sending_domain() -> str:
    return settings.takedown_from_address.rsplit("@", 1)[-1].strip(">").strip()


def send(*, to: str, subject: str, text: str) -> SendResult:
    try:
        resp = httpx.post(
            f"{settings.mailgun_api_base_url}/{sending_domain()}/messages",
            auth=("api", settings.mailgun_api_key),
            data={
                "from": f"Cordon Abuse Reporting <{settings.takedown_from_address}>",
                "to": to,
                "subject": subject,
                "text": text,
                "h:Reply-To": settings.takedown_reply_to,
                "h:Auto-Submitted": "auto-generated",
                "o:tag": "cordon-takedown",
            },
            timeout=settings.mailgun_send_timeout_seconds,
        )
    except httpx.HTTPError as exc:
        return SendResult(False, f"mailgun: {exc.__class__.__name__}")
    if resp.status_code >= 300:
        return SendResult(False, f"mailgun: HTTP {resp.status_code}")
    try:
        msg_id = str(resp.json().get("id") or "accepted")
    except ValueError:
        msg_id = "accepted"
    return SendResult(True, msg_id)
