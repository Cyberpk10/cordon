"""High-severity alert email to an account's admins, via the same Mailgun credentials the
phishing-simulation sender uses (app.simulation.mailgun_sender).

Plain text only. Degrades to a logged dry run when MAILGUN_API_KEY or the sending domain isn't
set, and never raises: an alert email failing must never break the request that raised it (the
in-app Notification row is the primary record)."""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass

import httpx
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.models import User

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class AlertResult:
    outcome: str  # sent | dry_run | no_recipients | error
    recipients: int = 0


def alert_email_configured() -> bool:
    return bool(settings.mailgun_api_key and settings.alert_sending_domain)


def admin_addresses(db: Session, account_id: uuid.UUID) -> list[str]:
    rows = (
        db.query(User.email)
        .filter(User.account_id == account_id, User.role == "admin", User.is_active.is_(True))
        .order_by(User.email)
        .all()
    )
    return [r[0] for r in rows if r[0]]


def send_alert_email(db: Session, account_id: uuid.UUID, *, subject: str, text: str) -> AlertResult:
    to = admin_addresses(db, account_id)
    if not to:
        return AlertResult("no_recipients")
    if not alert_email_configured():
        log.info("alert email (dry run, Mailgun not configured): %s → %d admin(s)", subject, len(to))
        return AlertResult("dry_run", len(to))
    try:
        resp = httpx.post(
            f"{settings.mailgun_api_base_url}/{settings.alert_sending_domain}/messages",
            auth=("api", settings.mailgun_api_key),
            data={
                "from": f"Cordon Alerts <alerts@{settings.alert_sending_domain}>",
                "to": ", ".join(to),
                "subject": subject,
                "text": text,
                "o:tag": "cordon-alert",
            },
            timeout=settings.mailgun_send_timeout_seconds,
        )
    except httpx.HTTPError as exc:
        log.warning("alert email failed: %s", exc.__class__.__name__)
        return AlertResult("error", len(to))
    if resp.status_code >= 300:
        log.warning("alert email failed: HTTP %s", resp.status_code)
        return AlertResult("error", len(to))
    return AlertResult("sent", len(to))


def send_user_email(to_address: str, *, subject: str, text: str) -> AlertResult:
    """One plain-text email to one address (password reset, etc.), same Mailgun credentials and
    same never-raises, degrade-to-dry-run contract as send_alert_email. The body can carry a
    secret link, so it is never logged; only the outcome is."""
    if not alert_email_configured():
        log.info("user email (dry run, Mailgun not configured): %s", subject)
        return AlertResult("dry_run", 1)
    try:
        resp = httpx.post(
            f"{settings.mailgun_api_base_url}/{settings.alert_sending_domain}/messages",
            auth=("api", settings.mailgun_api_key),
            data={
                "from": f"Cordon <no-reply@{settings.alert_sending_domain}>",
                "to": to_address,
                "subject": subject,
                "text": text,
                "o:tag": "cordon-account",
            },
            timeout=settings.mailgun_send_timeout_seconds,
        )
    except httpx.HTTPError as exc:
        log.warning("user email failed: %s", exc.__class__.__name__)
        return AlertResult("error", 1)
    if resp.status_code >= 300:
        log.warning("user email failed: HTTP %s", resp.status_code)
        return AlertResult("error", 1)
    return AlertResult("sent", 1)
