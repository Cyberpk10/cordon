"""Takedown reporting end to end: only confirmed high-confidence cases queue, per-URL evidence,
dry run records but sends nothing, live sends, reporters skip when unset, dedup/cooldown across
accounts, caps, kill switches, hold + cancel, analyst disagreement, isolation from scoring/D7."""

from __future__ import annotations

import json
import pathlib
import uuid
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

import httpx
import pytest
import respx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.core.config import settings
from app.db.models import (
    AuditLogEntry,
    AutonomyPolicy,
    Case,
    DetonationResult,
    Investigation,
    Label,
    MailboxAction,
    TakedownReport,
)
from app.takedown import rdap, service
from tests.conftest import _client_for, _create_account_and_user

PHISH_URL = "https://login.paypa1-secure.com/verify?id=1"
LEGIT_URL = "https://www.paypal.com/legal"
MAILGUN = "https://api.mailgun.net/v3/reports.cordon.test/messages"
BOOT = {"services": [[["com"], ["https://rdap.registry.example/"]]]}
RDAP_DOMAIN = "https://rdap.registry.example/domain/paypa1-secure.com"


def phish(*, sender="PayPal Security <security@paypa1-secure.com>", url=PHISH_URL, legit=True,
          to="victim@example.com") -> bytes:
    m = EmailMessage()
    m["From"] = sender
    m["To"] = to
    m["Subject"] = "Urgent: your account is suspended, verify now"
    m["Message-ID"] = f"<{uuid.uuid4().hex}@paypa1-secure.com>"
    m["Authentication-Results"] = "mx.google.com; spf=fail smtp.mailfrom=paypa1-secure.com; dkim=fail; dmarc=fail"
    body = ("Dear customer, your PayPal account is suspended. Verify your password and login immediately "
            f"within 24 hours or it will be closed: {url} .")
    if legit:
        body += f" See {LEGIT_URL}"
    m.set_content(body)
    return bytes(m)


def upload(c, raw: bytes) -> dict:
    r = c.post("/api/analyze", files={"file": ("m.eml", raw, "message/rfc822")})
    assert r.status_code == 200, r.text
    return r.json()


def reports(db, case_id=None) -> list[TakedownReport]:
    db.expire_all()
    q = db.query(TakedownReport)
    if case_id:
        q = q.filter(TakedownReport.case_id == uuid.UUID(str(case_id)))
    return q.order_by(TakedownReport.created_at).all()


def by_url(db, case_id) -> dict[str, TakedownReport]:
    return {r.indicator: r for r in reports(db, case_id)}


def run(db, *, minutes=0) -> int:
    return service.process_due(db, now=datetime.now(timezone.utc) + timedelta(minutes=minutes))


def events(db, kind: str) -> list[AuditLogEntry]:
    db.expire_all()
    return db.query(AuditLogEntry).filter(AuditLogEntry.event_type == kind).all()


@pytest.fixture()
def rdap_ok():
    rdap.reset()
    with respx.mock(assert_all_called=False) as mock:
        mock.get(rdap.BOOTSTRAP_URL).mock(return_value=httpx.Response(200, json=BOOT))
        mock.get(RDAP_DOMAIN).mock(return_value=httpx.Response(200, json={
            "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar"]]],
                          "entities": [{"roles": ["abuse"],
                                        "vcardArray": ["vcard", [["email", {}, "text", "abuse@registrar.example"]]]}]}],
            "events": [{"eventAction": "registration", "eventDate": "2026-12-01T00:00:00Z"}]}))
        yield mock
    rdap.reset()


def go_live(monkeypatch, *reporters: str) -> None:
    monkeypatch.setattr(settings, "takedown_dry_run", False)
    monkeypatch.setattr(settings, "mailgun_api_key", "key-test")
    monkeypatch.setattr(settings, "takedown_from_address", "abuse-reports@reports.cordon.test")
    monkeypatch.setattr(settings, "takedown_reply_to", "abuse@cordon.test")
    monkeypatch.setattr(settings, "phishtank_report_address", "me.12345@phishtank.example")
    for rep in reporters:
        monkeypatch.setattr(settings, f"takedown_enable_{rep}", True)


# ---- trigger ------------------------------------------------------------------------------------


def test_confirmed_case_queues_only_candidate_urls(authed_client, db_session):
    d = upload(authed_client, phish(url=PHISH_URL + " https://bit.ly/x1"))
    assert d["verdict"] == "malicious"
    rows = by_url(db_session, d["id"])
    assert set(rows) == {PHISH_URL, LEGIT_URL}  # bit.ly is a shared host: never a candidate
    assert all(r.status == "queued" and set(r.targets) == {"phishtank", "google_webrisk", "apwg", "registrar"}
               for r in rows.values())
    assert events(db_session, "takedown_queued")


def test_suspicious_case_queues_nothing(authed_client, db_session):
    m = EmailMessage()
    m["From"] = "Someone <a@unknown-sender.example>"
    m["To"] = "victim@example.com"
    m["Subject"] = "Please review urgently"
    m.set_content(f"Please review this urgently today: {PHISH_URL}")
    d = upload(authed_client, bytes(m))
    assert d["verdict"] != "malicious"
    assert reports(db_session, d["id"]) == []


def test_medium_confidence_needs_medium_threshold(authed_client, db_session):
    d = upload(authed_client, phish())
    case = db_session.get(Case, uuid.UUID(d["id"]))
    inv = db_session.query(Investigation).filter(Investigation.case_id == case.id).one()
    for r in reports(db_session, d["id"]):
        db_session.delete(r)
    inv.report = {**inv.report, "confidence": {**inv.report["confidence"], "level": "medium"}}
    db_session.commit()
    assert service.maybe_queue(db_session, case) == []
    authed_client.put("/api/takedown/policy", json={"confidence_threshold": "medium"})
    db_session.expire_all()
    assert len(service.maybe_queue(db_session, db_session.get(Case, case.id))) == 2


# ---- dry run --------------------------------------------------------------------------------------


def test_dry_run_records_exact_payload_and_sends_nothing(authed_client, db_session, rdap_ok):
    d = upload(authed_client, phish())
    sends = rdap_ok.post().mock(return_value=httpx.Response(200))  # any POST: Mailgun, Web Risk, OAuth
    assert run(db_session) == 2
    assert not sends.called
    rows = by_url(db_session, d["id"])
    phish_row, legit_row = rows[PHISH_URL], rows[LEGIT_URL]
    assert phish_row.basis == ["lookalike_domain"]
    assert all(t["status"] == "dry_run" for t in phish_row.targets.values())
    apwg = phish_row.targets["apwg"]["payload"]
    assert apwg["to"] == "reportphishing@apwg.org"
    assert "automated abuse report from Cordon" in apwg["text"] and "victim@example.com" not in apwg["text"]
    reg = phish_row.targets["registrar"]
    assert reg["recipient"] == "abuse@registrar.example" and reg["registrar"] == "Example Registrar"
    assert phish_row.targets["google_webrisk"]["payload"]["body"]["submission"]["uri"] == PHISH_URL
    # The legitimate link in the same phish: no evidence, never reported.
    assert legit_row.basis == [] and all(t["status"] == "skipped" for t in legit_row.targets.values())
    assert "no independent evidence" in legit_row.targets["apwg"]["reason"]
    assert len(events(db_session, "takedown_dry_run")) == 4


def test_case_api_shows_log_and_dry_run(authed_client, db_session, rdap_ok):
    d = upload(authed_client, phish(legit=False))
    run(db_session)
    body = authed_client.get(f"/api/cases/{d['id']}/takedown").json()
    assert body["policy"]["dry_run"] is True
    [rep] = body["reports"]
    assert rep["indicator"] == "hxxps://login[.]paypa1-secure[.]com/verify?id=1"  # defanged on the way out
    assert {t["status"] for t in rep["targets"]} == {"dry_run"}
    assert rep["basis"][0]["id"] == "lookalike_domain"


# ---- live -----------------------------------------------------------------------------------------


def _service_account() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()).decode()
    return json.dumps({"client_email": "svc@proj.iam.gserviceaccount.com", "private_key": pem,
                       "token_uri": "https://oauth2.googleapis.com/token"})


def test_live_sends_and_records_responses(authed_client, db_session, rdap_ok, monkeypatch):
    go_live(monkeypatch, "phishtank", "apwg", "registrar", "google_webrisk")
    monkeypatch.setattr(settings, "google_webrisk_project_id", "proj")
    monkeypatch.setattr(settings, "google_webrisk_credentials_json", _service_account())
    d = upload(authed_client, phish(legit=False))
    mailgun = rdap_ok.post(MAILGUN).mock(return_value=httpx.Response(200, json={"id": "<m1@mailgun>"}))
    rdap_ok.post("https://oauth2.googleapis.com/token").mock(
        return_value=httpx.Response(200, json={"access_token": "tok", "expires_in": 3600}))
    submit = rdap_ok.post("https://webrisk.googleapis.com/v1/projects/proj/uris:submit").mock(
        return_value=httpx.Response(200, json={"name": "projects/proj/operations/op1"}))
    run(db_session)
    [row] = reports(db_session, d["id"])
    assert {k: t["status"] for k, t in row.targets.items()} == {k: "sent" for k in row.targets}
    assert row.targets["google_webrisk"]["response"] == "projects/proj/operations/op1"
    assert row.targets["apwg"]["response"] == "<m1@mailgun>"
    sent_to = sorted(dict(httpx.QueryParams(c.request.content.decode()))["to"] for c in mailgun.calls)
    assert sent_to == ["abuse@registrar.example", "me.12345@phishtank.example", "reportphishing@apwg.org"]
    assert submit.calls[0].request.headers["Authorization"] == "Bearer tok"
    assert len(events(db_session, "takedown_sent")) == 4


def test_each_reporter_skips_cleanly_when_unset(authed_client, db_session, monkeypatch):
    monkeypatch.setattr(settings, "takedown_dry_run", False)
    monkeypatch.setattr(settings, "takedown_enable_apwg", True)  # flag on, but no Mailgun/from/reply-to
    d = upload(authed_client, phish(legit=False))
    with respx.mock(assert_all_called=False) as mock:
        any_call = mock.route().mock(return_value=httpx.Response(200))
        run(db_session)
    assert not any_call.called
    [row] = reports(db_session, d["id"])
    t = row.targets
    assert t["apwg"]["status"] == "skipped" and "not configured" in t["apwg"]["reason"]
    for rep in ("phishtank", "google_webrisk", "registrar"):
        assert t[rep]["status"] == "skipped" and "disabled" in t[rep]["reason"]


def test_reporter_error_never_touches_the_case(authed_client, db_session, rdap_ok, monkeypatch):
    go_live(monkeypatch, "apwg")
    d = upload(authed_client, phish(legit=False))
    before = db_session.get(Case, uuid.UUID(d["id"]))
    snapshot = (before.score, before.verdict, list(before.indicators))
    rdap_ok.post(MAILGUN).mock(return_value=httpx.Response(500))
    run(db_session)
    [row] = reports(db_session, d["id"])
    assert row.targets["apwg"]["status"] == "error" and "HTTP 500" in row.targets["apwg"]["response"]
    db_session.expire_all()
    after = db_session.get(Case, uuid.UUID(d["id"]))
    assert (after.score, after.verdict, list(after.indicators)) == snapshot


# ---- dedup, cooldown, caps -------------------------------------------------------------------------


def test_cooldown_dedupes_across_accounts_then_expires(authed_client, db_session, rdap_ok, monkeypatch):
    go_live(monkeypatch, "apwg")
    rdap_ok.post(MAILGUN).mock(return_value=httpx.Response(200, json={"id": "<m@x>"}))
    upload(authed_client, phish(legit=False))
    run(db_session)
    other = _client_for(_create_account_and_user(db_session, email="admin@other-co.example", account_name="Other"))
    d2 = upload(other, phish(legit=False, to="someone@other-co.example"))
    run(db_session)
    [row2] = reports(db_session, d2["id"])
    assert row2.targets["apwg"]["status"] == "skipped"
    assert row2.targets["apwg"]["reason"] == "already reported in the last 7 days"
    assert "other" not in json.dumps(row2.targets).lower().replace("other-co", "")  # names no account
    # After the cooldown the same URL can be reported again.
    first = reports(db_session)[0]
    first.targets = {**first.targets, "apwg": {**first.targets["apwg"],
                                               "submitted_at": (datetime.now(timezone.utc) - timedelta(days=8)).isoformat()}}
    first.submitted_at = datetime.now(timezone.utc) - timedelta(days=8)
    db_session.commit()
    d3 = upload(authed_client, phish(legit=False, to="third@example.com"))
    run(db_session)
    [row3] = reports(db_session, d3["id"])
    assert row3.targets["apwg"]["status"] == "sent"


def test_dry_run_record_does_not_block_live(authed_client, db_session, rdap_ok, monkeypatch):
    upload(authed_client, phish(legit=False))
    run(db_session)  # dry run
    go_live(monkeypatch, "apwg")
    rdap_ok.post(MAILGUN).mock(return_value=httpx.Response(200, json={"id": "<m@x>"}))
    d = upload(authed_client, phish(legit=False, to="b@example.com"))
    run(db_session)
    assert reports(db_session, d["id"])[0].targets["apwg"]["status"] == "sent"


def test_per_domain_cap_defers(authed_client, db_session, rdap_ok, monkeypatch):
    monkeypatch.setattr(settings, "takedown_max_per_domain_per_day", 2)
    ids = [upload(authed_client, phish(url=f"https://login.paypa1-secure.com/p{i}", legit=False,
                                       to=f"v{i}@example.com"))["id"] for i in range(3)]
    run(db_session)
    third = reports(db_session, ids[2])[0]
    assert third.status == "deferred" and third.targets["apwg"]["status"] == "deferred"
    assert "daily limit for this domain" in third.targets["apwg"]["reason"]


def test_per_reporter_hourly_cap(authed_client, db_session, rdap_ok, monkeypatch):
    monkeypatch.setattr(settings, "takedown_max_per_reporter_per_hour", 1)
    monkeypatch.setattr(settings, "takedown_max_per_domain_per_day", 100)
    a = upload(authed_client, phish(url="https://login.paypa1-secure.com/a", legit=False))["id"]
    b = upload(authed_client, phish(url="https://login.paypa1-secure.com/b", legit=False, to="x@example.com"))["id"]
    run(db_session)
    assert reports(db_session, a)[0].targets["phishtank"]["status"] == "dry_run"
    rb = reports(db_session, b)[0]
    assert rb.targets["phishtank"]["status"] == "deferred" and "hourly limit" in rb.targets["phishtank"]["reason"]


# ---- switches, hold, cancel, disagreement -----------------------------------------------------------


@pytest.mark.parametrize("switch", ["global", "account", "d5", "disabled"])
def test_kill_switches_halt(authed_client, db_session, monkeypatch, switch):
    d = upload(authed_client, phish(legit=False))
    if switch == "global":
        monkeypatch.setattr(settings, "takedown_kill_switch", True)
    elif switch == "disabled":
        monkeypatch.setattr(settings, "takedown_enabled", False)
    elif switch == "account":
        assert authed_client.put("/api/takedown/policy", json={"enabled": False}).status_code == 200
    else:
        account_id = db_session.get(Case, uuid.UUID(d["id"])).account_id
        pol = db_session.query(AutonomyPolicy).filter(AutonomyPolicy.account_id == account_id).first()
        if pol is None:
            pol = AutonomyPolicy(account_id=account_id)
            db_session.add(pol)
        pol.kill_switch = True
        db_session.commit()
    with respx.mock(assert_all_called=False) as mock:
        any_call = mock.route().mock(return_value=httpx.Response(200))
        run(db_session)
    assert not any_call.called
    [row] = reports(db_session, d["id"])
    assert row.status == "halted" and {t["status"] for t in row.targets.values()} == {"halted"}
    # And with the switch on, a new confirmed case queues nothing at all.
    d2 = upload(authed_client, phish(legit=False, to="new@example.com"))
    assert reports(db_session, d2["id"]) == []


def test_hold_window_and_cancel(authed_client, db_session, monkeypatch):
    monkeypatch.setattr(settings, "takedown_hold_minutes", 30)
    d = upload(authed_client, phish(legit=False))
    assert run(db_session) == 0  # not due yet
    [row] = reports(db_session, d["id"])
    assert row.status == "queued"
    r = authed_client.post(f"/api/takedown/reports/{row.id}/cancel")
    assert r.status_code == 200 and r.json()["status"] == "cancelled"
    assert run(db_session, minutes=31) == 0
    assert reports(db_session, d["id"])[0].status == "cancelled"
    assert authed_client.post(f"/api/takedown/reports/{row.id}/cancel").status_code == 409
    assert events(db_session, "takedown_cancelled")


def test_analyst_label_or_undone_quarantine_skips(authed_client, db_session):
    a = upload(authed_client, phish(legit=False))
    b = upload(authed_client, phish(legit=False, to="b@example.com"))
    case_a = db_session.get(Case, uuid.UUID(a["id"]))
    db_session.add(Label(account_id=case_a.account_id, case_id=case_a.id, analyst_verdict="safe", labeled_by="admin@example.com"))
    case_b = db_session.get(Case, uuid.UUID(b["id"]))
    db_session.add(MailboxAction(account_id=case_b.account_id, case_id=case_b.id, kind="move", status="undone",
                                 mailbox_address="o@example.com", gmail_message_id="m1", fingerprint="f",
                                 label="Cordon", nonce="n", expires_at=datetime.now(timezone.utc), actor="system"))
    db_session.commit()
    run(db_session)
    ra, rb = reports(db_session, a["id"])[0], reports(db_session, b["id"])[0]
    assert "analyst labeled the case safe" in ra.targets["apwg"]["reason"]
    assert rb.targets["apwg"]["reason"] == "the quarantine was undone"


def test_registrar_skipped_for_established_non_lookalike(authed_client, db_session, monkeypatch):
    # Detonation says malicious, but the domain is old and no look-alike: likely a compromised site.
    rdap.reset()
    raw = phish(sender="Billing <billing@paypa1-secure.com>", url="https://old-bakery.com/wp/login", legit=False)
    d = upload(authed_client, raw)
    case = db_session.get(Case, uuid.UUID(d["id"]))
    db_session.add(DetonationResult(account_id=case.account_id, case_id=case.id, kind="url",
                                    key="https://old-bakery.com/wp/login", provider="urlscan", status="complete",
                                    verdict="malicious", report_ref="https://urlscan.io/result/abc/",
                                    expires_at=datetime.now(timezone.utc) + timedelta(days=1)))
    db_session.commit()
    with respx.mock(assert_all_called=False) as mock:
        mock.get(rdap.BOOTSTRAP_URL).mock(return_value=httpx.Response(200, json=BOOT))
        mock.get("https://rdap.registry.example/domain/old-bakery.com").mock(return_value=httpx.Response(200, json={
            "entities": [], "events": [{"eventAction": "registration", "eventDate": "2009-01-01T00:00:00Z"}]}))
        run(db_session)
    row = by_url(db_session, d["id"])["https://old-bakery.com/wp/login"]
    assert row.basis == ["detonation_malicious"]
    assert row.targets["apwg"]["status"] == "dry_run"
    assert "urlscan.io/result/abc" in row.targets["apwg"]["payload"]["text"]
    assert row.targets["registrar"]["status"] == "skipped" and "established" in row.targets["registrar"]["reason"]
    rdap.reset()


# ---- policy + isolation ---------------------------------------------------------------------------


def test_policy_read_write_permissions(authed_client, analyst_authed_client, other_account_authed_client):
    p = analyst_authed_client.get("/api/takedown/policy").json()
    assert p["dry_run"] is True and p["confidence_threshold"] == "high"
    assert p["reporters"]["apwg"]["mode"] == "dry_run" and p["reporters"]["apwg"]["env"] == "off"
    assert analyst_authed_client.put("/api/takedown/policy", json={"enabled": False}).status_code == 403
    r = authed_client.put("/api/takedown/policy", json={"reporters": {"registrar": False}})
    assert r.status_code == 200 and r.json()["reporters"]["registrar"]["mode"] == "account_off"
    assert authed_client.put("/api/takedown/policy", json={"confidence_threshold": "low"}).status_code == 422
    assert authed_client.put("/api/takedown/policy", json={"surprise": 1}).status_code == 422
    assert other_account_authed_client.get("/api/takedown/policy").json()["reporters"]["registrar"]["account_enabled"]


def test_account_toggle_skips_reporter(authed_client, db_session, rdap_ok):
    authed_client.put("/api/takedown/policy", json={"reporters": {"registrar": False}})
    d = upload(authed_client, phish(legit=False))
    run(db_session)
    t = reports(db_session, d["id"])[0].targets
    assert t["registrar"]["status"] == "skipped" and t["registrar"]["reason"] == "turned off for this account"
    assert t["apwg"]["status"] == "dry_run"


def test_other_account_cannot_see_or_cancel(authed_client, db_session, other_account_authed_client, monkeypatch):
    monkeypatch.setattr(settings, "takedown_hold_minutes", 30)
    d = upload(authed_client, phish(legit=False))
    [row] = reports(db_session, d["id"])
    assert other_account_authed_client.get(f"/api/cases/{d['id']}/takedown").status_code == 404
    assert other_account_authed_client.post(f"/api/takedown/reports/{row.id}/cancel").status_code == 404
    assert other_account_authed_client.get("/api/takedown/reports").json()["reports"] == []


def test_d7_never_reads_takedown():
    root = pathlib.Path(__file__).resolve().parents[2] / "app"
    for path in list((root / "remediation_d7").rglob("*.py")) + [root / "scoring" / "risk_engine.py"]:
        assert "takedown" not in path.read_text(), path
