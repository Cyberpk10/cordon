"""D7 campaign clawback and retro-hunt.

When a message is quarantined, the add-on asks for a SWEEP for that case; when indicators
become known-bad, it asks for a RETRO-HUNT. Both return a search plan: Gmail search predicates
(criteria only), a move budget and an expiry. Nothing here moves anything or names a message.
The add-on runs each search, then sends every candidate through /v1/remediation/inbound like
any other message, where it is re-gated on its own and, if it qualifies, gets its own signed,
fingerprint-checked single-message directive. Sweep moves count against the separate campaign
cap and the sweep's budget (service.decide_and_maybe_issue).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta

from sqlalchemy.orm import Session

from app.auth.audit_log import log_event
from app.core.config import settings
from app.db.models import (
    Case,
    CampaignIndicator,
    CordonListEntry,
    D7Sweep,
    MailboxAction,
    MailboxRemediationPolicy,
    Notification,
)
from app.indicators import campaign_indicators as CI
from app.remediation_d7 import service as S

SWEEP_MAX_MOVES = 10
RETRO_MAX_MOVES = 10
MAX_RESULTS_PER_PREDICATE = 25
MAX_CANDIDATES = 50
RETRO_MAX_PREDICATES = 10
SWEEP_TTL = timedelta(minutes=30)
RETRO_TTL = timedelta(hours=6)
DEFAULT_LOOKBACK_DAYS = 30
MAX_LOOKBACK_DAYS = 90


# ---- indicators -------------------------------------------------------------------------------


def record_indicators(db: Session, case: Case, now: datetime | None = None) -> int:
    """Upsert this malicious case's campaign indicators. Never raises (analysis must never
    break on bookkeeping); returns the number of indicator values recorded."""
    if case.verdict != "malicious":
        return 0
    now = now or S.utcnow()
    try:
        with db.begin_nested():
            pairs = CI.extract(from_addr=case.from_addr, subject=case.subject, artifacts=case.artifacts)
            for kind, value in pairs:
                row = (
                    db.query(CampaignIndicator)
                    .filter(CampaignIndicator.account_id == case.account_id, CampaignIndicator.kind == kind,
                            CampaignIndicator.value == value)
                    .first()
                )
                if row is None:
                    db.add(CampaignIndicator(account_id=case.account_id, kind=kind, value=value,
                                             first_seen_at=now, last_seen_at=now, first_case_id=case.id,
                                             case_count=1))
                elif row.first_case_id != case.id:
                    row.last_seen_at = now
                    row.case_count = (row.case_count or 0) + 1
            db.flush()
        return len(pairs)
    except Exception:  # noqa: BLE001 - bookkeeping must never break analysis
        return 0


def _excluded(db: Session, account_id: uuid.UUID, mailbox: str) -> tuple[frozenset[str], frozenset[str]]:
    """Domains and addresses that never become a predicate: free-mail providers, the account's
    own domains, and the owner's own mailbox (a spoofed From of the owner)."""
    from app.indicators.domain_utils import registrable_domain
    from app.sender_baseline.loader import FREE_MAIL_DOMAINS, load_account_domains

    box = (mailbox or "").strip().lower()
    domains = set(FREE_MAIL_DOMAINS) | set(load_account_domains(db, account_id))
    if "@" in box:
        domains.add(registrable_domain(box.rsplit("@", 1)[1]))
    return frozenset(domains), frozenset({box} if box else set())


# ---- planning -------------------------------------------------------------------------------


def _blockers(db: Session, policy: MailboxRemediationPolicy, mailbox: str) -> str | None:
    if not settings.d7_directive_secret:
        return "D7_DIRECTIVE_SECRET is not set on the server."
    if not policy.enabled:
        return "Auto-quarantine is not enabled."
    if policy.halted_at is not None:
        return f"Auto-quarantine is halted ({policy.halt_reason})."
    if S.kill_switch_on(db, policy.account_id):
        return "The kill switch is on."
    if not S.mailbox_allowlisted(mailbox):
        return "Mailbox not in D7_ALLOWED_MAILBOXES."
    return None


def _room(db: Session, policy: MailboxRemediationPolicy, now: datetime) -> int:
    return max(0, policy.max_campaign_moves_per_hour - S.moves_in_window(db, policy.account_id, now, campaign=True))


def plan_view(sweep: D7Sweep) -> dict:
    """The response the add-on gets: search criteria and limits. No message ids, no directive."""
    return {
        "sweep_id": str(sweep.id), "kind": sweep.kind, "predicates": list(sweep.predicates or []),
        "budget": sweep.budget, "max_results_per_predicate": MAX_RESULTS_PER_PREDICATE,
        "max_candidates": MAX_CANDIDATES, "lookback_days": sweep.lookback_days,
        "expires_at": S._iso(sweep.expires_at), "reason": None,
    }


def refused(reason: str) -> dict:
    return {"sweep_id": None, "kind": None, "predicates": [], "budget": 0,
            "max_results_per_predicate": MAX_RESULTS_PER_PREDICATE, "max_candidates": MAX_CANDIDATES,
            "lookback_days": None, "expires_at": None, "reason": reason}


def plan_sweep(db: Session, policy: MailboxRemediationPolicy, mailbox: str, case_id: uuid.UUID,
               now: datetime | None = None) -> dict:
    """A campaign sweep for the siblings of one executed move. One sweep per seed move."""
    now = now or S.utcnow()
    why = _blockers(db, policy, mailbox)
    if why:
        return refused(why)
    seed = (
        db.query(MailboxAction)
        .filter(MailboxAction.account_id == policy.account_id, MailboxAction.case_id == case_id,
                MailboxAction.kind == "move", MailboxAction.status == "executed")
        .order_by(MailboxAction.executed_at.desc())
        .first()
    )
    if seed is None:
        return refused("A sweep needs a message Cordon has already quarantined for this case.")
    existing = db.query(D7Sweep).filter(D7Sweep.seed_action_id == seed.id).first()
    if existing is not None:
        if existing.status == "open" and S._aware(existing.expires_at) > now:
            return plan_view(existing)
        return refused("This campaign was already swept.")
    case = db.get(Case, case_id)
    if case is None:
        return refused("Unknown case.")
    room = _room(db, policy, now)
    if room <= 0:
        return refused("The campaign cap for this hour is used up.")
    domains, addrs = _excluded(db, policy.account_id, mailbox)
    art = case.artifacts or {}
    preds = CI.build_predicates(
        from_addr=case.from_addr, sender_domain=art.get("from_domain"), subject=case.subject,
        url_domains=art.get("link_domains"), attachment_names=art.get("attachment_names"),
        excluded_domains=domains, excluded_addresses=addrs,
    )
    if not preds:
        return refused("Nothing distinctive enough to search for.")
    sweep = D7Sweep(id=uuid.uuid4(), account_id=policy.account_id, kind="campaign", seed_case_id=case.id,
                    seed_action_id=seed.id, predicates=preds, budget=min(SWEEP_MAX_MOVES, room),
                    status="open", created_at=now, expires_at=now + SWEEP_TTL)
    db.add(sweep)
    db.flush()
    log_event(db, event_type="d7_sweep_planned", account_id=policy.account_id, detail={
        "sweep_id": str(sweep.id), "seed_action_id": str(seed.id), "case_id": str(case.id),
        "predicates": [p["query"] for p in preds], "budget": sweep.budget,
    })
    return plan_view(sweep)


def _confirmed_cases(db: Session, account_id: uuid.UUID, since: datetime | None,
                     upto: datetime | None = None) -> tuple[list[Case], set[uuid.UUID]]:
    """(cases with an executed move in (since, upto], case ids of undone moves). A move the
    owner undid was a false positive: its indicators are never hunted."""
    moves = (
        db.query(MailboxAction)
        .filter(MailboxAction.account_id == account_id, MailboxAction.kind == "move",
                MailboxAction.status.in_(("executed", "undone")), MailboxAction.case_id.is_not(None))
        .all()
    )
    undone = {m.case_id for m in moves if m.status == "undone"}
    def in_window(t: datetime | None) -> bool:
        t = S._aware(t)
        return (since is None or t > since) and (upto is None or t <= upto)

    ids = {m.case_id for m in moves if m.status == "executed" and m.case_id not in undone
           and in_window(m.executed_at or m.issued_at)}
    cases = db.query(Case).filter(Case.id.in_(ids)).all() if ids else []
    return cases, undone


def known_bad_indicators(db: Session, account_id: uuid.UUID, since: datetime | None,
                         upto: datetime | None = None) -> list[tuple[str, str]]:
    """Indicators that became known-bad in (since, upto] (None = unbounded): from confirmed
    quarantined cases and active D5 blocklist entries. Indicators also seen on an undone move
    are dropped."""
    cases, undone = _confirmed_cases(db, account_id, since, upto)
    bad: list[tuple[str, str]] = []
    for c in cases:
        for pair in CI.extract(from_addr=c.from_addr, subject=c.subject, artifacts=c.artifacts):
            if pair not in bad:
                bad.append(pair)
    entries = (
        db.query(CordonListEntry)
        .filter(CordonListEntry.account_id == account_id, CordonListEntry.list_name == "block",
                CordonListEntry.active.is_(True), CordonListEntry.kind.in_(("sender", "domain")))
        .all()
    )
    for e in entries:
        t = S._aware(e.created_at)
        if (since is None or t > since) and (upto is None or t <= upto):
            pair = ("from_addr" if e.kind == "sender" else "sender_domain", e.value.lower())
            if pair not in bad:
                bad.append(pair)
    if undone:
        fp = set()
        for c in db.query(Case).filter(Case.id.in_(undone)).all():
            fp.update(CI.extract(from_addr=c.from_addr, subject=c.subject, artifacts=c.artifacts))
        bad = [p for p in bad if p not in fp]
    return bad


def plan_retrohunt(db: Session, policy: MailboxRemediationPolicy, mailbox: str, *,
                   indicator: tuple[str, str] | None = None, lookback_days: int | None = None,
                   now: datetime | None = None) -> dict:
    """Search recent history for newly known-bad indicators (or one given indicator, which must
    already be known-bad for this account)."""
    now = now or S.utcnow()
    why = _blockers(db, policy, mailbox)
    if why:
        return refused(why)
    lookback = max(1, min(MAX_LOOKBACK_DAYS, lookback_days or DEFAULT_LOOKBACK_DAYS))
    if indicator is not None:
        kind, value = indicator[0], (indicator[1] or "").strip().lower()
        if (kind, value) not in known_bad_indicators(db, policy.account_id, None):
            return refused("That indicator isn't known-bad for this account (a quarantined case or a blocklist entry).")
        pairs = [(kind, value)]
    else:
        last = S._aware(policy.last_retrohunt_at)
        since = last or (now - timedelta(days=lookback))
        # New VALUES only: an indicator already known-bad at the last hunt was hunted then,
        # even if another case confirmed it again since.
        already = set(known_bad_indicators(db, policy.account_id, None, upto=last)) if last else set()
        pairs = [p for p in known_bad_indicators(db, policy.account_id, since) if p not in already]
        policy.last_retrohunt_at = now
    room = _room(db, policy, now)
    if room <= 0:
        return refused("The campaign cap for this hour is used up.")
    domains, addrs = _excluded(db, policy.account_id, mailbox)
    preds: list[dict] = []
    for kind, value in pairs:
        for p in CI.predicates_for_indicator(kind, value, excluded_domains=domains, excluded_addresses=addrs):
            if len(preds) < RETRO_MAX_PREDICATES and all(q["query"] != p["query"] for q in preds):
                preds.append(p)
    if not preds:
        return refused("No newly known-bad indicators to hunt for." if indicator is None
                       else "Gmail can't search for that indicator.")
    sweep = D7Sweep(id=uuid.uuid4(), account_id=policy.account_id, kind="retrohunt", predicates=preds,
                    budget=min(RETRO_MAX_MOVES, room), lookback_days=lookback, status="open",
                    created_at=now, expires_at=now + RETRO_TTL)
    db.add(sweep)
    db.flush()
    log_event(db, event_type="d7_retrohunt_planned", account_id=policy.account_id, detail={
        "sweep_id": str(sweep.id), "predicates": [p["query"] for p in preds], "budget": sweep.budget,
        "lookback_days": lookback, "indicators": len(pairs),
    })
    return plan_view(sweep)


# ---- sweeps in flight -----------------------------------------------------------------------


def open_sweep(db: Session, account_id: uuid.UUID, sweep_id: uuid.UUID, now: datetime | None = None) -> D7Sweep:
    """The sweep an /inbound candidate claims to come from; refuse anything not open and ours."""
    now = now or S.utcnow()
    sweep = db.get(D7Sweep, sweep_id)
    if sweep is None or sweep.account_id != account_id:
        raise S.D7Error("Unknown sweep.")
    if sweep.status != "open":
        raise S.D7Error(f"Sweep is {sweep.status}.")
    if S._aware(sweep.expires_at) <= now:
        sweep.status = "expired"
        raise S.D7Error("Sweep has expired.")
    return sweep


def _executed_members(db: Session, sweep_id: uuid.UUID) -> list[MailboxAction]:
    return (
        db.query(MailboxAction)
        .filter(MailboxAction.sweep_id == sweep_id, MailboxAction.kind == "move",
                MailboxAction.status.in_(("executed", "undone")))
        .all()
    )


def complete(db: Session, policy: MailboxRemediationPolicy, sweep_id: uuid.UUID,
             now: datetime | None = None) -> dict:
    """Close a sweep and send ONE summary notification for it. Idempotent: a second call
    returns the same counts and never a second notice."""
    now = now or S.utcnow()
    sweep = db.get(D7Sweep, sweep_id)
    if sweep is None or sweep.account_id != policy.account_id:
        raise S.D7Error("Unknown sweep.")
    moved = len(_executed_members(db, sweep.id))
    if sweep.status == "complete":
        return {"moved": sweep.moved_count, "withheld": sweep.withheld_count, "insert_notice": False}
    sweep.status, sweep.completed_at, sweep.moved_count = "complete", now, moved
    if moved:
        seed_case = db.get(Case, sweep.seed_case_id) if sweep.seed_case_id else None
        what = (f'related to "{(seed_case.subject or "(no subject)")[:100]}"' if seed_case
                else "matching newly known-bad indicators")
        db.add(Notification(
            account_id=policy.account_id, case_id=sweep.seed_case_id, action_id=None,
            title=("Cordon quarantined related messages from this campaign" if sweep.kind == "campaign"
                   else "Retro-hunt quarantined older messages"),
            body=(f"Cordon quarantined {moved} {'message' if moved == 1 else 'messages'} {what}, each checked "
                  f"on its own. Nothing was deleted. Undo all from Settings → Auto-quarantine."
                  + (f" {sweep.withheld_count} more qualified but were held back by the campaign limits."
                     if sweep.withheld_count else "")),
        ))
    log_event(db, event_type="d7_sweep_completed", account_id=policy.account_id, detail={
        "sweep_id": str(sweep.id), "kind": sweep.kind, "moved": moved, "withheld": sweep.withheld_count,
    })
    return {"moved": moved, "withheld": sweep.withheld_count, "insert_notice": bool(moved and policy.notify_email)}


def undo_all(db: Session, account_id: uuid.UUID, sweep_id: uuid.UUID, *, actor: str,
             now: datetime | None = None) -> int:
    """Queue one signed single-message undo directive per executed move in the campaign: the
    seed move (for a campaign sweep) and every move the sweep made. Returns how many."""
    sweep = db.get(D7Sweep, sweep_id)
    if sweep is None or sweep.account_id != account_id:
        raise S.D7Error("Unknown sweep.")
    moves = [m for m in _executed_members(db, sweep.id) if m.status == "executed"]
    if sweep.seed_action_id:
        seed = db.get(MailboxAction, sweep.seed_action_id)
        if seed is not None and seed.status == "executed":
            moves.insert(0, seed)
    for m in moves:
        S.request_undo(db, m, source="app", actor=actor, now=now)
    log_event(db, event_type="d7_sweep_undo_all", account_id=account_id,
              detail={"sweep_id": str(sweep.id), "queued": len(moves), "actor": actor})
    return len(moves)
