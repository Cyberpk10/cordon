"""D7 campaign clawback + retro-hunt, end to end against the real pipeline.

The fake add-on below can only search (like Gmail.Users.Messages.list) and act on one message
per directive (like Gmail.Users.Messages.modify). A sweep returns search criteria; every
candidate goes back through /v1/remediation/inbound and gets its own gate and directive.
"""

from __future__ import annotations

import re
import uuid

import pytest
from fastapi.testclient import TestClient

from app.autonomy.runner import policy_row_for
from app.db.models import (
    AuditLogEntry,
    CampaignIndicator,
    CordonListEntry,
    D7Sweep,
    MailboxAction,
    MailboxRemediationPolicy,
    Notification,
    RuleFeedback,
)
from app.indicators.campaign_indicators import PREDICATE_RE
from app.main import app
from app.remediation_d7 import directives as D
from app.core.config import settings
from tests.conftest import _client_for, _create_account_and_user
from tests.integration.test_mailbox_remediation_d7 import (  # noqa: F401 - fixtures
    LABEL,
    NEWSLETTER_BODY,
    OWNER_MAILBOX,
    FakeExecutor,
    FakeGmail,
    _d7_server,
    fingerprint,
    qualifying,
    setup,
)

SENDER = "security@paypa1-secure.com"


@pytest.fixture()
def campaign(setup):
    """`setup`, with the calibration sample (same sender as every campaign here) archived out of
    the inbox so it doesn't count as a sibling."""
    authed_client, ex, gmail = setup
    for m in gmail.messages.values():
        m["labels"].discard("INBOX")
    return authed_client, ex, gmail


def search(gmail: FakeGmail, query: str) -> list[str]:
    """Just enough of Gmail search for the predicate forms Cordon emits, over INBOX only."""
    assert PREDICATE_RE.match(query), query
    out = []
    for mid, m in gmail.messages.items():
        if "INBOX" not in m["labels"]:
            continue
        frm, subj, raw = m["from"].lower(), m["subject"].lower(), m["raw"].lower()
        if mt := re.fullmatch(r'from:"(.+)"', query):
            hit = frm == mt.group(1)
        elif mt := re.fullmatch(r"from:(.+)", query):
            hit = frm.endswith("@" + mt.group(1)) or frm.endswith("." + mt.group(1))
        elif mt := re.fullmatch(r"subject:\((.+)\)", query):
            hit = all(w in subj for w in mt.group(1).split())
        elif mt := re.fullmatch(r'"(.+)"', query):
            hit = mt.group(1) in raw
        else:
            hit = False
        if hit:
            out.append(mid)
    return out


def run_sweep(ex: FakeExecutor, plan: dict, skip: set[str]) -> dict:
    """What Code.gs runSweep_ does: search, feed each candidate to /inbound with the sweep_id,
    execute any directive, then complete. Returns per-candidate outcomes."""
    outcomes: dict[str, str] = {}
    for p in plan["predicates"]:
        for mid in search(ex.gmail, p["query"])[: plan["max_results_per_predicate"]]:
            if mid in skip or mid in outcomes:
                continue
            m = ex.gmail.messages[mid]
            body = ex.c.post("/v1/remediation/inbound", json={
                "raw_email": m["raw"], "gmail_message_id": mid, "mailbox": OWNER_MAILBOX,
                "fingerprint": fingerprint(m["from"], m["subject"]), "from_addr": m["from"],
                "sweep_id": plan["sweep_id"],
            })
            assert body.status_code == 200, body.text
            d = body.json()["directive"]
            outcomes[mid] = ex.execute(d) if d else "not_moved"
    done = ex.c.post(f"/v1/remediation/sweeps/{plan['sweep_id']}/complete", json={"mailbox": OWNER_MAILBOX})
    assert done.status_code == 200, done.text
    return {"outcomes": outcomes, "complete": done.json()}


def seed_move(ex: FakeExecutor, gmail: FakeGmail) -> tuple[str, str]:
    mid = gmail.deliver(*qualifying("Urgent: your account will be suspended"))
    body = ex.inbound(mid).json()
    assert ex.execute(body["directive"]) == "executed"
    return mid, body["case_id"]


def plan_for(ex: FakeExecutor, case_id: str):
    return ex.c.post("/v1/remediation/sweep", json={"mailbox": OWNER_MAILBOX, "case_id": case_id})


# ---- indicators -----------------------------------------------------------------------------


def test_malicious_case_persists_campaign_indicators_and_clean_does_not(campaign, db_session):
    _, ex, gmail = campaign
    db_session.query(CampaignIndicator).delete()  # the calibration sample ran in a rolled-back savepoint
    db_session.commit()
    ex.inbound(gmail.deliver(*qualifying()))
    kinds = {(r.kind, r.value) for r in db_session.query(CampaignIndicator).all()}
    assert ("from_addr", SENDER) in kinds and ("sender_domain", "paypa1-secure.com") in kinds
    assert any(k == "subject_fp" for k, _ in kinds) and ("url", "http://106.15.183.184") in kinds
    before = db_session.query(CampaignIndicator).count()
    ex.inbound(gmail.deliver("Weekly roundup", "News <news@shop.example.com>", NEWSLETTER_BODY))
    assert db_session.query(CampaignIndicator).count() == before


# ---- sweep ----------------------------------------------------------------------------------


def test_sweep_returns_search_criteria_only_and_needs_an_executed_move(campaign, db_session):
    _, ex, gmail = campaign
    # No move yet for this case: refused, nothing planned.
    pending_case = ex.inbound(gmail.deliver("Weekly roundup", "News <news@shop.example.com>", NEWSLETTER_BODY))
    r = plan_for(ex, str(uuid.uuid4()))
    assert r.status_code == 200 and r.json()["sweep_id"] is None and r.json()["predicates"] == []
    assert pending_case.status_code == 200

    _, case_id = seed_move(ex, gmail)
    plan = plan_for(ex, case_id).json()
    assert set(plan) == {"sweep_id", "kind", "predicates", "budget", "max_results_per_predicate",
                         "max_candidates", "lookback_days", "expires_at", "reason"}
    assert plan["kind"] == "campaign" and plan["budget"] >= 1
    queries = [p["query"] for p in plan["predicates"]]
    assert f'from:"{SENDER}"' in queries and all(PREDICATE_RE.match(q) for q in queries)
    assert not any("106.15.183.184" in q for q in queries)  # an IP literal is never a search term
    # Asking again returns the same sweep: one per seed.
    assert plan_for(ex, case_id).json()["sweep_id"] == plan["sweep_id"]
    events = [e for e in db_session.query(AuditLogEntry).all() if e.event_type == "d7_sweep_planned"]
    assert len(events) == 1


def test_each_sibling_gets_its_own_signed_directive(campaign, db_session):
    _, ex, gmail = campaign
    siblings = [gmail.deliver(*qualifying(f"Account notice {i}")) for i in range(3)]
    odd_one = gmail.deliver("Thanks for your order", f"PayPal Security <{SENDER}>", NEWSLETTER_BODY)
    bystander = gmail.deliver("Lunch?", "Sam <sam@example.org>", "See you at noon.")
    seed, case_id = seed_move(ex, gmail)

    plan = plan_for(ex, case_id).json()
    issued: list[dict] = []
    real_execute = ex.execute

    def spy(d):
        issued.append(d)
        return real_execute(d)

    ex.execute = spy
    res = run_sweep(ex, plan, skip={seed})

    for mid in siblings:
        assert res["outcomes"][mid] == "executed" and gmail.messages[mid]["labels"] == {LABEL}
    assert res["outcomes"][odd_one] == "not_moved" and gmail.messages[odd_one]["labels"] == {"INBOX"}
    assert bystander not in res["outcomes"] and gmail.messages[bystander]["labels"] == {"INBOX"}
    # One directive per sibling: its own id, its own fingerprint, its own signature and claim.
    assert sorted(d["gmail_message_id"] for d in issued) == sorted(siblings)
    assert len({d["sig"] for d in issued}) == 3
    for d in issued:
        m = gmail.messages[d["gmail_message_id"]]
        assert d["fingerprint"] == fingerprint(m["from"], m["subject"])
        assert D.verify(d, settings.d7_directive_secret)
    rows = db_session.query(MailboxAction).filter(MailboxAction.sweep_id == uuid.UUID(plan["sweep_id"])).all()
    assert len(rows) == 3 and all(r.status == "executed" for r in rows)
    assert res["complete"]["moved"] == 3


def test_one_summary_notification_per_sweep(campaign, db_session):
    authed_client, ex, gmail = campaign
    authed_client.put("/api/remediation/mailbox", json={"notify_email": True})
    for i in range(2):
        gmail.deliver(*qualifying(f"Account notice {i}"))
    seed, case_id = seed_move(ex, gmail)
    res = run_sweep(ex, plan_for(ex, case_id).json(), skip={seed})
    assert res["complete"] == {"moved": 2, "withheld": 0, "insert_notice": True}
    titles = [n.title for n in db_session.query(Notification).all()]
    assert titles.count("Moved to Cordon Quarantine") == 1  # the seed only
    assert titles.count("Cordon quarantined related messages from this campaign") == 1
    # Completing twice never sends a second notice.
    sid = db_session.query(D7Sweep).one().id
    again = ex.c.post(f"/v1/remediation/sweeps/{sid}/complete", json={"mailbox": OWNER_MAILBOX}).json()
    assert again["insert_notice"] is False


def test_sweep_budget_stops_without_halting_and_campaign_cap_halts(campaign, db_session):
    authed_client, ex, gmail = campaign
    for i in range(4):
        gmail.deliver(*qualifying(f"Account notice {i}"))
    seed, case_id = seed_move(ex, gmail)
    plan = plan_for(ex, case_id).json()
    sweep = db_session.get(D7Sweep, uuid.UUID(plan["sweep_id"]))
    sweep.budget = 2  # the sweep's own budget
    db_session.commit()
    res = run_sweep(ex, plan, skip={seed})
    assert sorted(res["outcomes"].values()) == ["executed", "executed", "not_moved", "not_moved"]
    policy = db_session.query(MailboxRemediationPolicy).one()
    db_session.refresh(policy)
    assert policy.halted_at is None and res["complete"]["withheld"] == 2
    # Sweep moves don't use the normal hourly cap: one normal move is counted there.
    state = authed_client.get("/api/remediation/mailbox").json()["policy"]
    assert state["moves_last_hour"] == 1 and state["campaign_moves_last_hour"] == 2

    # Now the hourly campaign cap: 2 already this hour, cap 3, a new campaign of 3 siblings.
    authed_client.put("/api/remediation/mailbox", json={"max_campaign_moves_per_hour": 3})
    others = [gmail.deliver(f"Invoice overdue {i}", "Billing <billing@invoice-paypa1.com>",
                            "Pay now: http://106.15.183.184/pay. Your account will be suspended within 24 hours. "
                            "Verify your password and login details immediately.") for i in range(4)]
    seed2 = others.pop()
    body = ex.inbound(seed2).json()
    assert body["directive"], body
    ex.execute(body["directive"])
    plan2 = plan_for(ex, body["case_id"]).json()
    assert plan2["budget"] == 1  # min(10, room left = 3 - 2)
    sweep2 = db_session.get(D7Sweep, uuid.UUID(plan2["sweep_id"]))
    sweep2.budget = 5  # pretend the budget allowed more, so the hourly cap is what stops it
    db_session.commit()
    res2 = run_sweep(ex, plan2, skip={seed2})
    assert list(res2["outcomes"].values()).count("executed") == 1
    db_session.refresh(policy)
    assert policy.halt_reason == "campaign_rate_cap"
    assert db_session.query(Notification).filter_by(title="Auto-quarantine halted").count() == 1


def test_kill_switch_stops_sweep_planning_and_claims(campaign, db_session, test_account):
    _, ex, gmail = campaign
    sib = gmail.deliver(*qualifying("Account notice"))
    seed, case_id = seed_move(ex, gmail)
    plan = plan_for(ex, case_id).json()
    m = gmail.messages[sib]
    d = ex.c.post("/v1/remediation/inbound", json={
        "raw_email": m["raw"], "gmail_message_id": sib, "mailbox": OWNER_MAILBOX,
        "fingerprint": fingerprint(m["from"], m["subject"]), "from_addr": m["from"],
        "sweep_id": plan["sweep_id"]}).json()["directive"]
    policy_row_for(db_session, test_account.account.id).kill_switch = True
    db_session.commit()
    assert ex.execute(d) == "no_go:kill_switch" and gmail.messages[sib]["labels"] == {"INBOX"}
    assert "kill switch" in plan_for(ex, case_id).json()["reason"] or plan_for(ex, case_id).json()["sweep_id"]
    fresh = ex.c.post("/v1/remediation/retrohunt", json={"mailbox": OWNER_MAILBOX}).json()
    assert fresh["sweep_id"] is None and "kill switch" in fresh["reason"]


def test_undo_all_restores_every_message_in_the_campaign(campaign, db_session):
    authed_client, ex, gmail = campaign
    sibs = [gmail.deliver(*qualifying(f"Account notice {i}")) for i in range(2)]
    seed, case_id = seed_move(ex, gmail)
    plan = plan_for(ex, case_id).json()
    run_sweep(ex, plan, skip={seed})
    state = authed_client.get("/api/remediation/mailbox").json()
    group = next(s for s in state["sweeps"] if s["id"] == plan["sweep_id"])
    assert group["executed"] == 2 and len(group["member_action_ids"]) == 2

    r = authed_client.post(f"/api/remediation/mailbox/sweeps/{plan['sweep_id']}/undo")
    assert r.status_code == 200 and r.json()["queued"] == 3  # the seed + 2 siblings
    undos = ex.c.get("/v1/remediation/pending", params={"mailbox": OWNER_MAILBOX}).json()["undos"]
    assert sorted(u["gmail_message_id"] for u in undos) == sorted([seed, *sibs])
    assert len({u["id"] for u in undos}) == 3  # one directive per message
    for u in undos:
        assert ex.execute(u) == "executed"
    for mid in [seed, *sibs]:
        assert gmail.messages[mid]["labels"] == {"INBOX"}
    moves = db_session.query(MailboxAction).filter_by(kind="move").all()
    db_session.expire_all()
    assert all(db_session.get(MailboxAction, m.id).status == "undone" for m in moves)
    assert db_session.query(RuleFeedback.action_id).distinct().count() == 3


# ---- retro-hunt -----------------------------------------------------------------------------


def test_retrohunt_uses_only_confirmed_indicators(campaign, db_session, test_account):
    _, ex, gmail = campaign
    old = gmail.deliver(*qualifying("Older notice"))  # sat in the inbox before the campaign was known
    seed, case_id = seed_move(ex, gmail)
    plan = ex.c.post("/v1/remediation/retrohunt", json={"mailbox": OWNER_MAILBOX}).json()
    assert plan["kind"] == "retrohunt" and plan["lookback_days"] == 30
    assert f'from:"{SENDER}"' in [p["query"] for p in plan["predicates"]]
    res = run_sweep(ex, plan, skip={seed})
    assert res["outcomes"][old] == "executed"
    # Nothing new since: a second hunt has nothing to look for.
    again = ex.c.post("/v1/remediation/retrohunt", json={"mailbox": OWNER_MAILBOX}).json()
    assert again["sweep_id"] is None and "No newly known-bad" in again["reason"]

    # A given indicator must already be known-bad for this account.
    made_up = ex.c.post("/v1/remediation/retrohunt", json={
        "mailbox": OWNER_MAILBOX, "indicator": {"kind": "sender_domain", "value": "example.org"}}).json()
    assert made_up["sweep_id"] is None and "isn't known-bad" in made_up["reason"]
    db_session.add(CordonListEntry(account_id=test_account.account.id, kind="domain", list_name="block",
                                   value="bad-sender.example", added_by="test"))
    db_session.commit()
    ok = ex.c.post("/v1/remediation/retrohunt", json={
        "mailbox": OWNER_MAILBOX, "indicator": {"kind": "sender_domain", "value": "bad-sender.example"},
        "lookback_days": 7}).json()
    assert ok["predicates"] == [{"kind": "sender_domain", "query": "from:bad-sender.example"}]
    assert ok["lookback_days"] == 7


def test_retrohunt_skips_indicators_from_undone_moves(campaign, db_session):
    authed_client, ex, gmail = campaign
    seed, case_id = seed_move(ex, gmail)
    move = db_session.query(MailboxAction).filter_by(kind="move").one()
    authed_client.post(f"/api/remediation/mailbox/actions/{move.id}/undo")
    u = ex.c.get("/v1/remediation/pending", params={"mailbox": OWNER_MAILBOX}).json()["undos"][0]
    assert ex.execute(u) == "executed"
    plan = ex.c.post("/v1/remediation/retrohunt", json={"mailbox": OWNER_MAILBOX}).json()
    assert plan["sweep_id"] is None  # the only "confirmed" case was a false positive


# ---- guards ---------------------------------------------------------------------------------


def test_sweep_routes_are_owner_only_and_sweep_ids_are_checked(campaign, db_session, test_account):
    _, ex, gmail = campaign
    seed, case_id = seed_move(ex, gmail)
    plan = plan_for(ex, case_id).json()
    assert ex.c.post("/v1/remediation/sweep", json={"mailbox": "x@example.com", "case_id": case_id}).status_code == 403
    assert ex.c.post("/v1/remediation/sweep", json={"mailbox": OWNER_MAILBOX, "case_id": case_id,
                                                    "query": "in:anywhere"}).status_code == 422
    other = _create_account_and_user(db_session, email="colleague@example.com", role="admin",
                                     account_id=test_account.account.id)
    oc = TestClient(app)
    oc.headers.update({"Authorization": f"Bearer {_client_for(other).post('/v1/keys', json={'name': 'k'}).json()['key']}"})
    assert oc.post("/v1/remediation/sweep", json={"mailbox": OWNER_MAILBOX, "case_id": case_id}).status_code == 403
    assert oc.post("/v1/remediation/retrohunt", json={"mailbox": OWNER_MAILBOX}).status_code == 403

    sib = gmail.deliver(*qualifying("Account notice"))
    m = gmail.messages[sib]
    body = {"raw_email": m["raw"], "gmail_message_id": sib, "mailbox": OWNER_MAILBOX,
            "fingerprint": fingerprint(m["from"], m["subject"]), "from_addr": m["from"]}
    assert ex.c.post("/v1/remediation/inbound", json={**body, "sweep_id": str(uuid.uuid4())}).status_code == 409
    sweep = db_session.get(D7Sweep, uuid.UUID(plan["sweep_id"]))
    from datetime import datetime, timedelta, timezone
    sweep.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    db_session.commit()
    assert ex.c.post("/v1/remediation/inbound", json={**body, "sweep_id": plan["sweep_id"]}).status_code == 409
    assert gmail.messages[sib]["labels"] == {"INBOX"}


@pytest.mark.parametrize("subject", [
    'Verify OR in:anywhere {label:inbox} "now" -from:me',
    "Re: Fwd: account) OR (in:trash",
])
def test_hostile_subject_cannot_widen_the_search(campaign, db_session, subject):
    _, ex, gmail = campaign
    mid = gmail.deliver(*qualifying(subject))
    body = ex.inbound(mid).json()
    ex.execute(body["directive"])
    plan = plan_for(ex, body["case_id"]).json()
    for p in plan["predicates"]:
        assert PREDICATE_RE.match(p["query"])
        assert not re.search(r"\bOR\b|in:|label:|[{}]|-from", p["query"])
