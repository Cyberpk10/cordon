"""Canary lifecycle and trip recording (the DB side of app.deception).

Invariants:
- Cordon only records interaction with its own tokens. Nothing here makes a request to, or
  takes any action against, the source of a trip. The only outbound call is the alert email to
  the account's own admins (app.notify.alert_email).
- The public trip endpoint never learns more than "valid live token or not", and its response
  doesn't depend on that (app.api.routes.canary). Storage per canary is capped per hour;
  trip_count still counts every hit.
- Every mint, retire, trip and alert writes an audit-log row (trips: up to the hourly cap).
"""

from __future__ import annotations

import logging
import threading
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import event, func
from sqlalchemy.orm import Session

from app.analysis import result_cache
from app.auth.audit_log import log_event
from app.core.config import settings
from app.core.defang import defang_text
from app.db.models import Canary, CanaryTrip, Case, MailboxRemediationPolicy, Notification, User
from app.deception import tokens as T
from app.indicators.deception import CANARY_CREDENTIAL_SEEN, DECEPTION_IDS, HONEYTOKEN_RECIPIENT, \
    canary_secrets_in, decoy_recipients
from app.notify.alert_email import send_alert_email

log = logging.getLogger(__name__)

# Tests set RUN_IN_BACKGROUND = False and point SESSION_FACTORY at the test DB.
RUN_IN_BACKGROUND = True
SESSION_FACTORY = None
NOTIFY_EVERY = timedelta(minutes=1)


class DeceptionError(ValueError):
    pass


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _iso(dt: datetime | None) -> str | None:
    return _aware(dt).isoformat() if dt else None


TYPE_LABELS = {
    "url": "trip URL",
    "cred_string": "fake credential",
    "honeytoken_address": "decoy address",
    "decoy_doc": "decoy document",
}


# ---- minting ------------------------------------------------------------------------------------


def validate_decoy_address(db: Session, account_id: uuid.UUID, address: str) -> str:
    """The normalized decoy, or DeceptionError. A decoy equal to a real mailbox would flag (and,
    with auto-quarantine on, move) every message, so those are refused."""
    a = (address or "").strip().lower()
    if not T.EMAIL_RE.match(a) or len(a) > 254:
        raise DeceptionError("Enter one exact email address (no wildcards or bare domains).")
    users = {e.lower() for (e,) in db.query(User.email).filter(User.account_id == account_id).all() if e}
    if a in users:
        raise DeceptionError("That's a real user's address in this account; a decoy must be one nobody uses.")
    policy_mailbox = db.query(MailboxRemediationPolicy.mailbox_address).filter(
        MailboxRemediationPolicy.account_id == account_id).scalar()
    protected = {m.strip().lower() for m in settings.d7_allowed_mailboxes if m}
    if policy_mailbox:
        protected.add(policy_mailbox.strip().lower())
    if a in protected:
        raise DeceptionError("That's the auto-quarantine mailbox itself; use a separate alias or a plus-address.")
    clash = db.query(Canary.id).filter(Canary.account_id == account_id, Canary.type == "honeytoken_address",
                                       Canary.value == a, Canary.retired_at.is_(None)).first()
    if clash:
        raise DeceptionError("That address is already a live decoy.")
    return a


def mint(db: Session, *, account_id: uuid.UUID, user_id: uuid.UUID | None, type: str, label: str,
         planted_at: str | None = None, cred_format: str = "aws", address: str | None = None,
         doc_format: str = "docx", filename: str | None = None) -> Canary:
    if type not in T.CANARY_TYPES:
        raise DeceptionError("Unknown canary type.")
    label = (label or "").strip()[:120]
    if not label:
        raise DeceptionError("Give the canary a label.")
    meta: dict = {}
    value: str | None = None
    if type == "cred_string":
        if cred_format not in T.CRED_FORMATS:
            raise DeceptionError("Unknown credential format.")
        meta["format"] = cred_format
        if cred_format == "aws":
            value, meta["secret"] = T.fake_aws_keypair()
        else:
            value = T.fake_api_token()
    elif type == "honeytoken_address":
        value = validate_decoy_address(db, account_id, address or "")
    elif type == "decoy_doc":
        if doc_format not in T.DOC_FORMATS:
            raise DeceptionError("Unknown document format.")
        name = (filename or "").strip().replace("/", "_").replace("\\", "_")[:80] or "Q4-payroll-credentials"
        if not name.lower().endswith("." + doc_format):
            name = f"{name}.{doc_format}"
        meta.update(format=doc_format, filename=name)
    row = Canary(account_id=account_id, type=type, label=label, token=T.new_token(), value=value,
                 planted_at=(planted_at or "").strip()[:300] or None, created_by=user_id, meta=meta)
    db.add(row)
    db.flush()
    log_event(db, event_type="canary_minted", account_id=account_id, user_id=user_id,
              detail={"canary_id": str(row.id), "type": type, "label": label, "planted_at": row.planted_at})
    if type in ("honeytoken_address", "cred_string"):
        result_cache.clear_account(account_id)  # cached analyses predate this decoy
    return row


def retire(db: Session, canary: Canary, user_id: uuid.UUID | None) -> None:
    if canary.retired_at is None:
        canary.retired_at = utcnow()
        log_event(db, event_type="canary_retired", account_id=canary.account_id, user_id=user_id,
                  detail={"canary_id": str(canary.id), "type": canary.type, "label": canary.label})
        result_cache.clear_account(canary.account_id)


# ---- views --------------------------------------------------------------------------------------


def trip_url_for(c: Canary) -> str | None:
    return T.trip_url(settings.public_api_base_url, c.token) if c.type in T.HTTP_TRIP_TYPES else None


def plant_value(c: Canary) -> str | None:
    """What the admin plants: the credential snippet, or the decoy address. Cordon-generated."""
    meta = c.meta or {}
    if c.type == "cred_string":
        return T.credential_snippet(meta.get("format", "aws"), c.value or "", meta.get("secret"), trip_url_for(c) or "")
    if c.type == "honeytoken_address":
        return c.value
    if c.type == "url":
        return trip_url_for(c)
    return None


def trip_view(t: CanaryTrip) -> dict:
    return {
        "id": str(t.id), "at": _iso(t.at), "source": t.source, "ip": t.ip, "forwarded_for": t.forwarded_for,
        "user_agent": t.user_agent, "referer": t.referer, "automated": bool(t.automated),
        "case_id": str(t.case_id) if t.case_id else None, "detail": t.detail or {},
    }


def canary_view(c: Canary, trips: list[CanaryTrip], *, reveal: bool) -> dict:
    meta = c.meta or {}
    return {
        "id": str(c.id), "type": c.type, "type_label": TYPE_LABELS.get(c.type, c.type), "label": c.label,
        "planted_at": c.planted_at, "created_at": _iso(c.created_at), "retired_at": _iso(c.retired_at),
        "active": c.retired_at is None, "trip_count": c.trip_count or 0, "last_trip_at": _iso(c.last_trip_at),
        "tripped": (c.trip_count or 0) > 0,
        "format": meta.get("format"), "filename": meta.get("filename"),
        # Admins see what to plant; analysts see that it exists.
        "trip_url": trip_url_for(c) if reveal else None,
        "plant_value": plant_value(c) if reveal else None,
        "trips": [trip_view(t) for t in trips],
    }


def list_canaries(db: Session, account_id: uuid.UUID, *, trips_per: int = 50) -> list[tuple[Canary, list[CanaryTrip]]]:
    rows = (db.query(Canary).filter(Canary.account_id == account_id)
            .order_by(Canary.retired_at.isnot(None), Canary.created_at.desc()).all())
    out = []
    for c in rows:
        trips = (db.query(CanaryTrip).filter(CanaryTrip.canary_id == c.id)
                 .order_by(CanaryTrip.at.desc()).limit(trips_per).all())
        out.append((c, trips))
    return out


# ---- trips --------------------------------------------------------------------------------------


def _bump(db: Session, c: Canary, now: datetime) -> None:
    # One UPDATE, so concurrent hits never lose a count.
    db.query(Canary).filter(Canary.id == c.id).update(
        {Canary.trip_count: Canary.trip_count + 1, Canary.last_trip_at: now}, synchronize_session=False)


def _stored_last_hour(db: Session, c: Canary, now: datetime) -> int:
    return db.query(func.count(CanaryTrip.id)).filter(
        CanaryTrip.canary_id == c.id, CanaryTrip.at >= now - timedelta(hours=1)).scalar() or 0


def _due(meta: dict, key: str, every: timedelta, now: datetime) -> bool:
    last = meta.get(key)
    try:
        return last is None or now - datetime.fromisoformat(last) >= every
    except (TypeError, ValueError):
        return True


def _stamp(c: Canary, key: str, now: datetime) -> None:
    c.meta = {**(c.meta or {}), key: now.isoformat()}  # reassign: plain JSON isn't mutation-tracked


def _alert_text(c: Canary, lines: list[str]) -> str:
    return "\n".join([
        f"Cordon canary \"{c.label}\" ({TYPE_LABELS.get(c.type, c.type)}) was tripped.",
        "",
        *lines,
        f"Planted at: {c.planted_at or 'not recorded'}",
        "",
        "Only someone who found this decoy could have touched it. Cordon recorded the interaction "
        "and did nothing else: no request was made to the source.",
        f"Details: {settings.app_base_url}/",
    ])


def record_http_trip(db: Session, token: str, *, ip: str | None, forwarded_for: str | None,
                     user_agent: str | None, referer: str | None,
                     now: datetime | None = None) -> tuple[uuid.UUID, str, str] | None:
    """Record a hit on a trip URL. Returns (account_id, subject, text) when an alert email is due,
    else None. Unknown, retired and honeytoken-address tokens record nothing."""
    if not token or len(token) > 64:
        return None
    now = now or utcnow()
    c = (db.query(Canary).filter(Canary.token == token, Canary.retired_at.is_(None),
                                 Canary.type.in_(T.HTTP_TRIP_TYPES)).first())
    if c is None:
        return None
    ua, ref, xff = T.clip(user_agent), T.clip(referer), T.clip(forwarded_for)
    automated = T.looks_automated(ua)
    _bump(db, c, now)
    stored = _stored_last_hour(db, c, now)
    if stored < settings.canary_max_trips_per_hour:
        db.add(CanaryTrip(canary_id=c.id, account_id=c.account_id, at=now, source="http", ip=T.clip(ip, 64),
                          forwarded_for=xff, user_agent=ua, referer=ref, automated=automated))
        log_event(db, event_type="canary_tripped", account_id=c.account_id, ip_address=T.clip(ip, 64),
                  detail={"canary_id": str(c.id), "type": c.type, "label": c.label, "automated": automated})
    elif _due(c.meta or {}, "capped_logged_at", timedelta(hours=1), now):
        _stamp(c, "capped_logged_at", now)  # one audit row per capped hour, not one per hit
        log_event(db, event_type="canary_trip_storage_capped", account_id=c.account_id,
                  detail={"canary_id": str(c.id), "per_hour": settings.canary_max_trips_per_hour})
    meta = c.meta or {}
    who = "an automated client (link preview, scanner or script)" if automated else "an unrecognized client"
    if _due(meta, "last_notified_at", NOTIFY_EVERY, now):
        db.add(Notification(account_id=c.account_id, title=f"Canary tripped: {c.label}",
                            body=defang_text(f"Your {TYPE_LABELS.get(c.type, c.type)} \"{c.label}\" was opened by "
                                             f"{who} from {ip or 'an unknown IP'}. Recorded only; nothing was "
                                             f"sent back to the source.")))
        _stamp(c, "last_notified_at", now)
    if _due(meta, "last_emailed_at", timedelta(minutes=settings.canary_alert_email_minutes), now):
        _stamp(c, "last_emailed_at", now)
        tag = " (likely automated)" if automated else ""
        text = _alert_text(c, [
            f"Time (UTC): {now.strftime('%Y-%m-%d %H:%M:%S')}",
            f"Source IP (as claimed, spoofable): {ip or 'unknown'}",
            f"X-Forwarded-For: {defang_text(xff or '-')}",
            f"User-agent: {defang_text(ua or '-')}",
            f"Referer: {defang_text(ref or '-')}",
        ])
        return c.account_id, f"[Cordon] Canary tripped{tag}: {c.label}", text
    return None


def after_case_saved(db: Session, case: Case, parsed) -> None:
    """A saved case that hit a decoy address or carried a canary credential: record the trip
    against each matching canary, notify, and email the admins once the case commits. Never
    raises: a deception failure must not break analysis."""
    try:
        ids = {i.get("id") for i in (case.indicators or []) if isinstance(i, dict)}
        if not ids & DECEPTION_IDS or parsed is None:
            return
        now = utcnow()
        live = (db.query(Canary).filter(Canary.account_id == case.account_id, Canary.retired_at.is_(None),
                                        Canary.type.in_(("honeytoken_address", "cred_string"))).all())
        decoys = frozenset(c.value for c in live if c.type == "honeytoken_address" and c.value)
        secrets = frozenset(c.value for c in live if c.type == "cred_string" and c.value)
        hit_addresses = set(decoy_recipients(parsed, decoys)) if HONEYTOKEN_RECIPIENT in ids else set()
        hit_secrets = set(canary_secrets_in(parsed, secrets)) if CANARY_CREDENTIAL_SEEN in ids else set()
        detail = {"from": (case.from_addr or "")[:254], "subject": (case.subject or "")[:200]}
        for c in live:
            if c.value not in hit_addresses and c.value not in hit_secrets:
                continue
            _bump(db, c, now)
            if _stored_last_hour(db, c, now) < settings.canary_max_trips_per_hour:
                db.add(CanaryTrip(canary_id=c.id, account_id=c.account_id, at=now, source="email",
                                  case_id=case.id, detail=detail))
            kind = "honeytoken_hit" if c.type == "honeytoken_address" else "canary_credential_seen"
            log_event(db, event_type=kind, account_id=c.account_id,
                      detail={"canary_id": str(c.id), "label": c.label, "case_id": str(case.id), **detail})
            what = (f"Mail from {detail['from'] or 'an unknown sender'} was sent to your decoy address {c.value}"
                    if c.type == "honeytoken_address" else
                    f"Mail from {detail['from'] or 'an unknown sender'} contains your canary credential \"{c.label}\"")
            db.add(Notification(account_id=c.account_id, case_id=case.id, title=f"Decoy tripped: {c.label}",
                                body=defang_text(f"{what}. Cordon opened a maximum-severity case.")))
            if _due(c.meta or {}, "last_emailed_at", timedelta(minutes=settings.canary_alert_email_minutes), now):
                _stamp(c, "last_emailed_at", now)
                text = _alert_text(c, [
                    f"Time (UTC): {now.strftime('%Y-%m-%d %H:%M:%S')}",
                    f"From: {defang_text(detail['from'] or '-')}",
                    f"Subject: {defang_text(detail['subject'] or '-')}",
                    "Cordon opened a maximum-severity case for this message.",
                ])
                _after_commit(db, c.account_id, f"[Cordon] Decoy tripped: {c.label}", text)
    except Exception:  # noqa: BLE001
        log.exception("Deception hook failed; the case is unaffected")


# ---- alert delivery -----------------------------------------------------------------------------


def _after_commit(db: Session, account_id: uuid.UUID, subject: str, text: str) -> None:
    def _start(_session: Session) -> None:
        if RUN_IN_BACKGROUND:
            threading.Thread(target=deliver_alert, args=(account_id, subject, text), daemon=True).start()
        else:
            deliver_alert(account_id, subject, text)

    event.listen(db, "after_commit", _start, once=True)


def deliver_alert(account_id: uuid.UUID, subject: str, text: str) -> None:
    """Email the account's admins on a fresh session and audit the outcome. Never raises."""
    from app.db.session import SessionLocal

    db = (SESSION_FACTORY or SessionLocal)()
    try:
        result = send_alert_email(db, account_id, subject=subject, text=text)
        log_event(db, event_type="canary_alert_sent", account_id=account_id,
                  detail={"subject": subject, "outcome": result.outcome, "recipients": result.recipients})
        db.commit()
    except Exception:  # noqa: BLE001
        log.exception("Canary alert delivery failed")
        db.rollback()
    finally:
        db.close()
