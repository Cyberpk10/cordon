"""Takedown reporting: queue on confirmation, send after a hold, record everything.

Guarantees:
- Reporting only. Reporters are third-party abuse desks (PhishTank's reporting address, Google
  Web Risk, APWG, the registrar's abuse contact via RDAP). Nothing here resolves, fetches, scans
  or contacts the reported URL or its hosting.
- Confirmed + high confidence only (eligibility.confirmed), and every URL needs its own evidence
  basis, recomputed at send time.
- Dry run by default: the exact recipient and content are recorded and nothing is sent. Dry run
  records intent even for reporters not yet configured, so the log can be reviewed before any
  reporter is turned on. Live sending needs TAKEDOWN_DRY_RUN=false, the reporter's flag and key,
  and the account's toggle.
- Hold window, dedup/cooldown (across accounts), per-domain and per-reporter caps; kill switches
  (global, account, D5) checked at queue time and again at send time.
- Never touches Case scoring fields, never read by D7 (app.remediation_d7 doesn't import this),
  never raises into analysis: maybe_queue swallows everything, process_due runs in the sweeper.
"""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.auth.audit_log import log_event
from app.core.config import settings
from app.db.models import (
    AutonomyPolicy,
    Case,
    DetonationResult,
    Investigation,
    Label,
    MailboxAction,
    MailboxRemediationPolicy,
    TakedownPolicy,
    TakedownReport,
    User,
)
from app.storage.raw_email_store import load_raw_email
from app.takedown import eligibility as el
from app.takedown import evidence, rdap
from app.takedown.reporters import email_reporter, webrisk

log = logging.getLogger(__name__)

PENDING = ("queued", "deferred")
DEFER_MINUTES = 15
DEFERRED_EXPIRY = timedelta(hours=24)
BATCH = 50
_ENV_FLAG = {
    "phishtank": "TAKEDOWN_ENABLE_PHISHTANK",
    "google_webrisk": "TAKEDOWN_ENABLE_GOOGLE_WEBRISK",
    "apwg": "TAKEDOWN_ENABLE_APWG",
    "registrar": "TAKEDOWN_ENABLE_REGISTRAR",
}


class TakedownError(ValueError):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _iso(dt: datetime | None) -> str | None:
    return _aware(dt).isoformat() if dt else None


# ---- configuration -----------------------------------------------------------------------------


def _env_enabled(rep: str) -> bool:
    return bool(getattr(settings, f"takedown_enable_{rep}"))


def _env_configured(rep: str) -> tuple[bool, str]:
    if rep == "google_webrisk":
        return webrisk.configured(), "GOOGLE_WEBRISK_PROJECT_ID and GOOGLE_WEBRISK_CREDENTIALS_JSON"
    need = "MAILGUN_API_KEY, TAKEDOWN_FROM_ADDRESS and TAKEDOWN_REPLY_TO"
    if rep == "phishtank":
        return email_reporter.configured() and bool(settings.phishtank_report_address), \
            need + " and PHISHTANK_REPORT_ADDRESS"
    if rep == "apwg":
        return email_reporter.configured() and bool(settings.takedown_apwg_address), need
    return email_reporter.configured(), need


def env_status(rep: str) -> str:
    """off | no_key | ready: whether this reporter could send if dry run were off."""
    if not _env_enabled(rep):
        return "off"
    return "ready" if _env_configured(rep)[0] else "no_key"


def get_policy(db: Session, account_id: uuid.UUID) -> TakedownPolicy:
    row = db.query(TakedownPolicy).filter(TakedownPolicy.account_id == account_id).first()
    if row is None:
        row = TakedownPolicy(account_id=account_id, enabled=True, confidence_threshold="high",
                             reporters={r: True for r in el.REPORTERS})
        db.add(row)
        db.flush()
    return row


def _account_on(policy: TakedownPolicy, rep: str) -> bool:
    return bool((policy.reporters or {}).get(rep, True))


def reporter_status(policy: TakedownPolicy) -> dict[str, dict]:
    out = {}
    for rep in el.REPORTERS:
        env = env_status(rep)
        if not policy.enabled or not _account_on(policy, rep):
            mode = "account_off"
        elif settings.takedown_dry_run:
            mode = "dry_run"
        else:
            mode = "live" if env == "ready" else env
        out[rep] = {"label": el.REPORTER_LABELS[rep], "env": env, "account_enabled": _account_on(policy, rep),
                    "mode": mode, "env_flag": _ENV_FLAG[rep], "needs": _env_configured(rep)[1]}
    return out


def policy_view(policy: TakedownPolicy) -> dict:
    return {
        "enabled": policy.enabled,
        "confidence_threshold": policy.confidence_threshold,
        "reporters": reporter_status(policy),
        "dry_run": settings.takedown_dry_run,
        "globally_enabled": settings.takedown_enabled,
        "kill_switch": settings.takedown_kill_switch,
        "hold_minutes": settings.takedown_hold_minutes,
        "cooldown_days": settings.takedown_cooldown_days,
        "updated_by": policy.updated_by,
        "updated_at": _iso(policy.updated_at),
        "controls": list(el.CONTROL_CONTEXT),
    }


def update_policy(db: Session, policy: TakedownPolicy, user: User, *, enabled: bool | None,
                  confidence_threshold: str | None, reporters: dict[str, bool] | None,
                  ip: str | None = None) -> TakedownPolicy:
    before = {"enabled": policy.enabled, "confidence_threshold": policy.confidence_threshold,
              "reporters": dict(policy.reporters or {})}
    if enabled is not None:
        policy.enabled = enabled
    if confidence_threshold is not None:
        if confidence_threshold not in el.THRESHOLDS:
            raise TakedownError("Confidence threshold must be high or medium.")
        policy.confidence_threshold = confidence_threshold
    if reporters is not None:
        unknown = set(reporters) - set(el.REPORTERS)
        if unknown:
            raise TakedownError(f"Unknown reporter: {sorted(unknown)[0]}")
        policy.reporters = {**{r: True for r in el.REPORTERS}, **(policy.reporters or {}), **reporters}
    policy.updated_by = user.email
    policy.updated_at = _now()
    log_event(db, event_type="takedown_policy_updated", account_id=policy.account_id, user_id=user.id,
              detail={"before": before, "after": {"enabled": policy.enabled,
                                                  "confidence_threshold": policy.confidence_threshold,
                                                  "reporters": policy.reporters}}, ip_address=ip)
    db.flush()
    return policy


# ---- eligibility inputs ------------------------------------------------------------------------


def _investigation(db: Session, case: Case) -> Investigation | None:
    return (db.query(Investigation)
            .filter(Investigation.account_id == case.account_id, Investigation.case_id == case.id)
            .order_by(Investigation.updated_at.desc()).first())


def _confidence_level(db: Session, case: Case) -> str | None:
    inv = _investigation(db, case)
    report = (inv.report if inv is not None else None) or {}
    return (report.get("confidence") or {}).get("level")


def _confirmed(db: Session, case: Case, policy: TakedownPolicy) -> tuple[bool, str]:
    return el.confirmed(
        verdict=case.verdict,
        rules=el.rules_score(case.score, case.llm_intent_risk, getattr(case, "detonation_points", 0)),
        confidence_level=_confidence_level(db, case),
        threshold=policy.confidence_threshold,
    )


def _excluded_domains(db: Session, account_id: uuid.UUID) -> frozenset[str]:
    from app.indicators.domain_utils import registrable_domain
    from app.sender_baseline.loader import FREE_MAIL_DOMAINS, load_account_domains

    out = set(FREE_MAIL_DOMAINS) | set(load_account_domains(db, account_id))
    d7 = db.query(MailboxRemediationPolicy).filter(MailboxRemediationPolicy.account_id == account_id).first()
    if d7 is not None and d7.mailbox_address and "@" in d7.mailbox_address:
        out.add(registrable_domain(d7.mailbox_address.rsplit("@", 1)[1].lower()))
    return frozenset(out)


def _halt_reason(db: Session, account_id: uuid.UUID, policy: TakedownPolicy) -> str | None:
    if not settings.takedown_enabled:
        return "takedown reporting is disabled (TAKEDOWN_ENABLED=false)"
    if settings.takedown_kill_switch:
        return "global kill switch is on (TAKEDOWN_KILL_SWITCH)"
    if not policy.enabled:
        return "takedown reporting is off for this account"
    d5 = db.query(AutonomyPolicy).filter(AutonomyPolicy.account_id == account_id).first()
    if d5 is not None and d5.kill_switch:
        return "the account's autonomy kill switch is on"
    return None


# ---- queueing (called from the analysis path; never raises) ------------------------------------


def maybe_queue(db: Session, case: Case) -> list[TakedownReport]:
    try:
        with db.begin_nested():
            return _queue(db, case)
    except Exception:  # noqa: BLE001 - takedown must never break analysis
        log.exception("Takedown queueing failed for case %s", case.id)
        return []


def _queue(db: Session, case: Case) -> list[TakedownReport]:
    if (case.channel or "email") != "email" or case.verdict != "malicious":
        return []
    policy = get_policy(db, case.account_id)
    if _halt_reason(db, case.account_id, policy):
        return []
    ok, _why = _confirmed(db, case, policy)
    if not ok:
        return []
    hrefs = list((case.artifacts or {}).get("link_hrefs") or [])
    candidates, _excluded = el.candidate_urls(hrefs, _excluded_domains(db, case.account_id))
    existing = {r.indicator for r in db.query(TakedownReport.indicator)
                .filter(TakedownReport.account_id == case.account_id, TakedownReport.case_id == case.id)}
    now = _now()
    rows = []
    for url in candidates[: settings.takedown_max_urls_per_case]:
        if url in existing:
            continue
        row = TakedownReport(
            id=uuid.uuid4(), account_id=case.account_id, case_id=case.id, indicator=url, indicator_kind="url",
            domain=el.domain_of(url), basis=[], status="queued",
            targets={rep: {"status": "queued"} for rep in el.REPORTERS},
            evidence_ref={"case_id": str(case.id)}, created_at=now,
            not_before=now + timedelta(minutes=settings.takedown_hold_minutes),
        )
        row.evidence_ref = {"report_id": str(row.id), "case_id": str(case.id)}
        db.add(row)
        rows.append(row)
        log_event(db, event_type="takedown_queued", account_id=case.account_id,
                  detail={"report_id": str(row.id), "case_id": str(case.id), "url": url,
                          "not_before": _iso(row.not_before), "dry_run": settings.takedown_dry_run})
    db.flush()
    return rows


# ---- processing (the sweeper) --------------------------------------------------------------------


def process_due(db: Session, now: datetime | None = None) -> int:
    """Process due reports (queued/deferred, past not_before). Commits per report. Never raises."""
    now = now or _now()
    processed = 0
    try:
        stale = (db.query(TakedownReport)
                 .filter(TakedownReport.status == "deferred", TakedownReport.created_at < now - DEFERRED_EXPIRY).all())
        for row in stale:
            _finish_pending(row, "expired", "not sent within 24 hours (rate limits)")
            row.status = "expired"
        db.commit()
        due = (db.query(TakedownReport)
               .filter(TakedownReport.status.in_(PENDING), TakedownReport.not_before <= now)
               .order_by(TakedownReport.not_before).limit(BATCH).all())
        ids = [r.id for r in due]
    except Exception:  # noqa: BLE001
        log.exception("Takedown sweep failed")
        db.rollback()
        return 0
    for rid in ids:
        try:
            row = db.get(TakedownReport, rid)
            if row is None or row.status not in PENDING:
                continue
            _process(db, row, now)
            db.commit()
            processed += 1
        except Exception:  # noqa: BLE001 - one report's failure never stops the rest
            log.exception("Takedown report %s failed", rid)
            db.rollback()
            row = db.get(TakedownReport, rid)
            if row is not None and row.status in PENDING:
                _finish_pending(row, "error", "internal error while processing")
                row.status = "done"
                row.processed_at = now
                db.commit()
    return processed


def _finish_pending(row: TakedownReport, status: str, reason: str) -> None:
    targets = {k: dict(v) for k, v in (row.targets or {}).items()}
    for t in targets.values():
        if t.get("status") in PENDING:
            t["status"] = status
            t["reason"] = reason
    row.targets = targets


def _skip_all(db: Session, row: TakedownReport, status: str, reason: str, now: datetime) -> None:
    _finish_pending(row, status, reason)
    row.status = "halted" if status == "halted" else "done"
    row.processed_at = now
    log_event(db, event_type="takedown_halted" if status == "halted" else "takedown_skipped",
              account_id=row.account_id, detail={"report_id": str(row.id), "case_id": str(row.case_id),
                                                 "url": row.indicator, "reason": reason})


def _analyst_disagrees(db: Session, case: Case) -> str | None:
    label = (db.query(Label).filter(Label.case_id == case.id).order_by(Label.created_at.desc()).first())
    if label is not None and label.analyst_verdict != "malicious":
        return f"an analyst labeled the case {label.analyst_verdict}"
    return None


def _move_undone(db: Session, case: Case) -> bool:
    return db.query(MailboxAction).filter(MailboxAction.case_id == case.id, MailboxAction.kind == "move",
                                          MailboxAction.status == "undone").first() is not None


def _url_detonation(db: Session, row: TakedownReport) -> tuple[dict[str, str], list[str], list[str]]:
    q = (db.query(DetonationResult)
         .filter(DetonationResult.account_id == row.account_id, DetonationResult.kind == "url",
                 DetonationResult.key == row.indicator, DetonationResult.status == "complete").all())
    verdicts = {row.indicator: "malicious"} if any(r.verdict == "malicious" for r in q) else {}
    refs = [r.report_ref for r in q if r.verdict == "malicious" and (r.report_ref or "").startswith("https://")]
    return verdicts, refs, [str(r.id) for r in q]


def _intel_hit(url: str) -> bool:
    if not settings.enable_threat_intel_indicators:
        return False
    from app.threat_intel.loader import match_url

    return match_url(url) is not None


def _redact_set(db: Session, case: Case) -> set[str]:
    users = {e.lower() for (e,) in db.query(User.email).filter(User.account_id == case.account_id) if e}
    return users | {str(a).lower() for a in (case.to_addresses or [])}


def _sent_like(mode_dry: bool) -> tuple[str, ...]:
    # A dry-run record never counts against live sending; in dry run, earlier dry-run records
    # dedupe too, so the log shows what a live system would really have sent.
    return ("sent", "dry_run") if mode_dry else ("sent",)


def _recent(db: Session, *, since: datetime, indicator: str | None = None, domain: str | None = None,
            exclude: uuid.UUID) -> list[TakedownReport]:
    q = db.query(TakedownReport).filter(TakedownReport.submitted_at >= since, TakedownReport.id != exclude)
    if indicator is not None:
        q = q.filter(TakedownReport.indicator == indicator)
    if domain is not None:
        q = q.filter(TakedownReport.domain == domain)
    return q.all()


def _target_done_since(r: TakedownReport, rep: str, statuses: tuple[str, ...], since: datetime) -> bool:
    t = (r.targets or {}).get(rep) or {}
    at = t.get("submitted_at")
    if t.get("status") not in statuses or not at:
        return False
    try:
        return _aware(datetime.fromisoformat(at)) >= since
    except ValueError:
        return False


def _dedup_reason(db: Session, row: TakedownReport, rep: str, now: datetime, dry: bool) -> str | None:
    since = now - timedelta(days=settings.takedown_cooldown_days)
    statuses = _sent_like(dry)
    by_url = _recent(db, since=since, indicator=row.indicator, exclude=row.id)
    if any(_target_done_since(r, rep, statuses, since) for r in by_url):
        return f"already reported in the last {settings.takedown_cooldown_days} days"
    if rep == "registrar" and row.domain:
        by_domain = _recent(db, since=since, domain=row.domain, exclude=row.id)
        if any(_target_done_since(r, rep, statuses, since) for r in by_domain):
            return f"this domain was already reported to its registrar in the last {settings.takedown_cooldown_days} days"
    return None


def _cap_reason(db: Session, row: TakedownReport, rep: str, now: datetime, dry: bool) -> str | None:
    statuses = _sent_like(dry)
    hour = now - timedelta(hours=1)
    n = sum(_target_done_since(r, rep, statuses, hour) for r in _recent(db, since=hour, exclude=row.id))
    if n >= settings.takedown_max_per_reporter_per_hour:
        return f"hourly limit for this reporter reached ({settings.takedown_max_per_reporter_per_hour}); will retry"
    if row.domain:
        day = now - timedelta(days=1)
        n = sum(_target_done_since(r, rep, statuses, day) for r in _recent(db, since=day, domain=row.domain,
                                                                           exclude=row.id))
        if n >= settings.takedown_max_per_domain_per_day:
            return f"daily limit for this domain reached ({settings.takedown_max_per_domain_per_day}); will retry"
    return None


def _process(db: Session, row: TakedownReport, now: datetime) -> None:
    policy = get_policy(db, row.account_id)
    halt = _halt_reason(db, row.account_id, policy)
    if halt:
        _skip_all(db, row, "halted", halt, now)
        return
    case = db.get(Case, row.case_id) if row.case_id else None
    if case is None:
        _skip_all(db, row, "skipped", "the case no longer exists", now)
        return
    ok, why = _confirmed(db, case, policy)
    if not ok:
        _skip_all(db, row, "skipped", f"no longer confirmed: {why}", now)
        return
    if (why := _analyst_disagrees(db, case)) or (why := "the quarantine was undone" if _move_undone(db, case) else None):
        _skip_all(db, row, "skipped", why, now)
        return
    why = el.exclusion_reason(row.indicator, _excluded_domains(db, row.account_id))
    if why:
        _skip_all(db, row, "skipped", why, now)
        return

    verdicts, scan_refs, det_ids = _url_detonation(db, row)
    basis = el.basis_for(row.indicator, detonation_verdicts=verdicts, intel_url_hit=_intel_hit(row.indicator),
                         lookalikes=el.lookalike_domains(case.indicators or []))
    row.basis = basis
    row.evidence_ref = {**(row.evidence_ref or {}), "detonation_result_ids": det_ids}
    if not basis:
        _skip_all(db, row, "skipped", "no independent evidence this exact URL is malicious "
                                      "(not reported; the email may link to legitimate sites too)", now)
        return

    raw = load_raw_email(case.raw_email_path) if case.raw_email_path else None
    headers = evidence.sanitized_headers(raw, from_addr=case.from_addr, subject=case.subject,
                                         redact=_redact_set(db, case))
    dry = settings.takedown_dry_run
    targets = {k: dict(v) for k, v in (row.targets or {}).items()}
    ctx = {"headers": headers, "scan_refs": scan_refs, "basis": basis, "case": case}
    for rep in el.REPORTERS:
        t = targets.get(rep) or {"status": "queued"}
        if t.get("status") not in PENDING:
            continue
        targets[rep] = _process_target(db, row, rep, t, now, dry, policy, ctx)
    row.targets = targets
    statuses = {t.get("status") for t in targets.values()}
    if "deferred" in statuses:
        row.status = "deferred"
        row.not_before = now + timedelta(minutes=DEFER_MINUTES)
    else:
        row.status = "done"
    row.processed_at = now
    if statuses & {"sent", "dry_run"}:
        row.submitted_at = now
    db.flush()


def _process_target(db: Session, row: TakedownReport, rep: str, t: dict, now: datetime, dry: bool,
                    policy: TakedownPolicy, ctx: dict) -> dict:
    mode = "dry_run" if dry else "live"

    def done(status: str, reason: str | None = None, **extra) -> dict:
        out = {"status": status, "mode": mode, "reason": reason, **extra}
        if status in ("skipped", "error", "halted"):
            log_event(db, event_type="takedown_error" if status == "error" else "takedown_skipped",
                      account_id=row.account_id, detail={"report_id": str(row.id), "reporter": rep,
                                                         "url": row.indicator, "reason": reason})
        return out

    if not _account_on(policy, rep):
        return done("skipped", "turned off for this account")
    if not dry:
        env = env_status(rep)
        if env == "off":
            return done("skipped", f"reporter disabled ({_ENV_FLAG[rep]} is off)")
        if env == "no_key":
            return done("skipped", f"reporter not configured (needs {_env_configured(rep)[1]})")
    if why := _dedup_reason(db, row, rep, now, dry):
        return done("skipped", why)
    if why := _cap_reason(db, row, rep, now, dry):
        return {"status": "deferred", "mode": mode, "reason": why}

    case: Case = ctx["case"]
    ref = f"cordon-takedown-{row.id}"
    common = dict(url=row.indicator, domain=row.domain, basis=ctx["basis"], verdict=case.verdict,
                  score=int(case.score or 0), headers=ctx["headers"], ref=ref,
                  reply_to=settings.takedown_reply_to, scan_refs=ctx["scan_refs"])
    extra: dict = {}
    if rep == "google_webrisk":
        body = evidence.webrisk_body(row.indicator, ctx["basis"])
        recipient = "Google Web Risk Submission API"
        payload = {"kind": "api", "endpoint": webrisk.SUBMIT_URL.format(
            project=settings.google_webrisk_project_id or "<project>"), "body": body}
    else:
        if rep == "registrar":
            if not row.domain:
                return done("skipped", "IP-address URL: there is no registrar to report to")
            info = rdap.lookup(row.domain)
            if info.error == "lookup_failed":
                return {"status": "deferred", "mode": mode, "reason": "registrar lookup failed; will retry"}
            if info.error == "not_registered":
                return done("skipped", "the registry has no record of this domain (unregistered or already removed)")
            if info.error == "no_rdap_server":
                return done("skipped", "no RDAP service for this domain's TLD; no abuse contact found")
            allowed, why = el.registrar_allowed(ctx["basis"], _aware(info.registered_at), now,
                                                settings.takedown_registrar_max_domain_age_days)
            extra = {"registrar": info.registrar, "registered_at": _iso(info.registered_at)}
            if not allowed:
                return done("skipped", why, **extra)
            if not info.abuse_email:
                return done("skipped", "no abuse contact found for the registrar", **extra)
            recipient = info.abuse_email
            subject, text = evidence.render_email(rep, registrar=info.registrar, **common)
        else:
            recipient = settings.phishtank_report_address if rep == "phishtank" else settings.takedown_apwg_address
            recipient = recipient or "(PhishTank reporting address not set)"
            subject, text = evidence.render_email(rep, **common)
        payload = {"kind": "email", "to": recipient, "from": settings.takedown_from_address or "(not set)",
                   "reply_to": settings.takedown_reply_to or "(not set)", "subject": subject, "text": text}

    if dry:
        log_event(db, event_type="takedown_dry_run", account_id=row.account_id,
                  detail={"report_id": str(row.id), "reporter": rep, "url": row.indicator, "recipient": recipient})
        return {"status": "dry_run", "mode": mode, "reason": "dry run: nothing was sent", "recipient": recipient,
                "submitted_at": now.isoformat(), "response": None, "payload": payload, **extra}

    result = (webrisk.submit(payload["body"]) if rep == "google_webrisk"
              else email_reporter.send(to=recipient, subject=payload["subject"], text=payload["text"]))
    if not result.ok:
        return done("error", "the reporter rejected or failed the submission", recipient=recipient,
                    submitted_at=None, response=result.response, payload=payload, **extra)
    log_event(db, event_type="takedown_sent", account_id=row.account_id,
              detail={"report_id": str(row.id), "reporter": rep, "url": row.indicator, "recipient": recipient,
                      "response": result.response})
    return {"status": "sent", "mode": mode, "reason": None, "recipient": recipient,
            "submitted_at": now.isoformat(), "response": result.response, "payload": payload, **extra}


# ---- human actions + views -----------------------------------------------------------------------


def cancel(db: Session, row: TakedownReport, user: User, ip: str | None = None) -> TakedownReport:
    if row.status not in PENDING:
        raise TakedownError(f"Only a queued report can be cancelled (this one is {row.status}).")
    _finish_pending(row, "cancelled", f"cancelled by {user.email}")
    row.status = "cancelled"
    row.cancelled_by = user.email
    row.processed_at = _now()
    log_event(db, event_type="takedown_cancelled", account_id=row.account_id, user_id=user.id,
              detail={"report_id": str(row.id), "case_id": str(row.case_id), "url": row.indicator}, ip_address=ip)
    db.flush()
    return row


def report_view(row: TakedownReport, *, include_payload: bool = True) -> dict:
    targets = []
    for rep in el.REPORTERS:
        t = dict((row.targets or {}).get(rep) or {})
        if not include_payload:
            t.pop("payload", None)
        targets.append({"reporter": rep, "label": el.REPORTER_LABELS[rep], **t})
    return {
        "id": str(row.id),
        "case_id": str(row.case_id) if row.case_id else None,
        "indicator": row.indicator,
        "indicator_kind": row.indicator_kind,
        "domain": row.domain,
        "basis": [{"id": b, "label": el.BASIS_LABELS.get(b, b)} for b in row.basis or []],
        "status": row.status,
        "targets": targets,
        "evidence_ref": row.evidence_ref,
        "created_at": _iso(row.created_at),
        "not_before": _iso(row.not_before),
        "processed_at": _iso(row.processed_at),
        "submitted_at": _iso(row.submitted_at),
        "cancelled_by": row.cancelled_by,
        "controls": list(el.CONTROL_CONTEXT),
    }
