"""Deception layer end to end: minting, the public trip endpoint (records, alerts, leaks nothing,
rate-limited), honeytoken addresses forcing a max-severity case (and a D7 move when enabled),
canary credentials seen in mail, throttles, and account isolation."""

from __future__ import annotations

import uuid
from email.message import EmailMessage

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

from app.core.config import settings
from app.db.models import AuditLogEntry, Canary, CanaryTrip, Case, MailboxAction, Notification
from app.main import app
from tests.conftest import _client_for, _create_account_and_user
from tests.integration.test_mailbox_remediation_d7 import (  # noqa: F401 - fixtures
    OWNER_MAILBOX,
    FakeExecutor,
    FakeGmail,
    _d7_server,
    fingerprint,
    key_client,
    new_id,
    setup,
)

DECOY = "owner+billing123@example.com"
MAILGUN = "https://api.mailgun.net/v3/alerts.example.test/messages"
CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120 Safari/537.36"


def mint(c: TestClient, **body) -> dict:
    r = c.post("/api/deception/canaries", json={"label": "test canary", **body})
    assert r.status_code == 201, r.text
    return r.json()


def token_of(canary: dict) -> str:
    return canary["trip_url"].rsplit("/", 1)[1]


def raw_email(*, to="someone@example.com", cc=None, subject="Hello", body="Just checking in.",
              sender="Mallory <mallory@evil.example>") -> bytes:
    m = EmailMessage()
    m["From"] = sender
    m["To"] = to
    if cc:
        m["Cc"] = cc
    m["Subject"] = subject
    m["Message-ID"] = f"<{uuid.uuid4().hex}@evil.example>"
    m.set_content(body)
    return bytes(m)


def upload(c: TestClient, raw: bytes) -> dict:
    r = c.post("/api/analyze", files={"file": ("m.eml", raw, "message/rfc822")})
    assert r.status_code == 200, r.text
    return r.json()


def events(db, kind: str) -> list[AuditLogEntry]:
    db.expire_all()
    return db.query(AuditLogEntry).filter(AuditLogEntry.event_type == kind).all()


# ---- minting --------------------------------------------------------------------------------------


def test_mint_each_type(authed_client, db_session):
    url = mint(authed_client, type="url", planted_at="Confluence: IT runbook")
    assert url["trip_url"].startswith(f"{settings.public_api_base_url}/v1/canary/")
    assert url["plant_value"] == url["trip_url"] and url["planted_at"] == "Confluence: IT runbook"

    aws = mint(authed_client, type="cred_string", cred_format="aws")
    assert "aws_access_key_id = AKIA" in aws["plant_value"] and aws["trip_url"] in aws["plant_value"]
    api = mint(authed_client, type="cred_string", cred_format="api_token")
    assert "API_TOKEN=sk_live_" in api["plant_value"]

    decoy = mint(authed_client, type="honeytoken_address", address=DECOY.upper())
    assert decoy["plant_value"] == DECOY and decoy["trip_url"] is None

    doc = mint(authed_client, type="decoy_doc", doc_format="docx", filename="Q4 payroll")
    assert doc["filename"] == "Q4 payroll.docx"
    r = authed_client.get(f"/api/deception/canaries/{doc['id']}/document")
    assert r.status_code == 200 and r.content[:2] == b"PK"
    import io
    import zipfile
    rels = zipfile.ZipFile(io.BytesIO(r.content)).read("word/_rels/document.xml.rels").decode()
    assert doc["trip_url"] in rels

    listed = authed_client.get("/api/deception/canaries").json()
    assert len(listed["canaries"]) == 5 and listed["suggested_decoy"].endswith("@example.com")
    assert {e.detail["type"] for e in events(db_session, "canary_minted")} == {
        "url", "cred_string", "honeytoken_address", "decoy_doc"}


def test_mint_is_admin_only_and_list_hides_plant_values_from_analysts(authed_client, analyst_authed_client, client):
    mint(authed_client, type="url")
    assert analyst_authed_client.post("/api/deception/canaries", json={"type": "url", "label": "x"}).status_code == 403
    assert client.post("/api/deception/canaries", json={"type": "url", "label": "x"}).status_code == 401
    [c] = analyst_authed_client.get("/api/deception/canaries").json()["canaries"]
    assert c["trip_url"] is None and c["plant_value"] is None


def test_decoy_address_refuses_real_mailboxes(authed_client, test_account):
    for bad in (test_account.user.email, OWNER_MAILBOX, "example.com", "*@example.com"):
        r = authed_client.post("/api/deception/canaries",
                               json={"type": "honeytoken_address", "label": "x", "address": bad})
        assert r.status_code == 422, bad
    mint(authed_client, type="honeytoken_address", address=DECOY)
    dup = authed_client.post("/api/deception/canaries", json={"type": "honeytoken_address", "label": "x", "address": DECOY})
    assert dup.status_code == 422


def test_retire_keeps_history(authed_client, client, db_session):
    c = mint(authed_client, type="url")
    client.get(f"/v1/canary/{token_of(c)}", headers={"User-Agent": CHROME})
    r = authed_client.delete(f"/api/deception/canaries/{c['id']}")
    assert r.status_code == 200 and r.json()["active"] is False
    client.get(f"/v1/canary/{token_of(c)}")
    [row] = authed_client.get("/api/deception/canaries").json()["canaries"]
    assert row["trip_count"] == 1 and len(row["trips"]) == 1  # the retired token recorded nothing
    assert events(db_session, "canary_retired")


# ---- the public trip endpoint -------------------------------------------------------------------


def test_trip_records_forensics_notifies_audits_and_emails(authed_client, client, db_session, monkeypatch):
    monkeypatch.setattr(settings, "mailgun_api_key", "key-test")
    monkeypatch.setattr(settings, "alert_sending_domain", "alerts.example.test")
    c = mint(authed_client, type="url", label="Runbook link", planted_at="Confluence")
    with respx.mock(assert_all_called=False) as mock:
        sent = mock.post(MAILGUN).mock(return_value=httpx.Response(200, json={"id": "<m@mg>"}))
        r = client.get(f"/v1/canary/{token_of(c)}", headers={
            "User-Agent": CHROME, "Referer": "https://evil.example/loot", "X-Forwarded-For": "198.51.100.7"})
    assert r.status_code == 200 and r.headers["content-type"] == "image/gif"

    [row] = authed_client.get("/api/deception/canaries").json()["canaries"]
    assert row["tripped"] and row["trip_count"] == 1 and row["last_trip_at"]
    [trip] = row["trips"]
    assert trip["user_agent"] == CHROME and trip["forwarded_for"] == "198.51.100.7" and trip["ip"]
    assert trip["referer"] == "hxxps://evil[.]example/loot"  # attacker text, defanged on the way out
    assert trip["automated"] is False and trip["source"] == "http"

    note = db_session.query(Notification).filter(Notification.title == "Canary tripped: Runbook link").one()
    assert "nothing was sent back" in note.body
    assert events(db_session, "canary_tripped")
    [alert] = events(db_session, "canary_alert_sent")
    assert alert.detail["outcome"] == "sent"
    assert sent.call_count == 1
    form = sent.calls[0].request.content.decode()
    assert "admin%40example.com" in form and "Runbook+link" in form
    assert "evil.example%2Floot" not in form  # referer defanged in the email too


def test_alert_email_is_dry_run_without_mailgun(authed_client, client, db_session):
    c = mint(authed_client, type="url")
    with respx.mock(assert_all_called=False) as mock:
        client.get(f"/v1/canary/{token_of(c)}")
        assert not mock.calls
    [alert] = events(db_session, "canary_alert_sent")
    assert alert.detail["outcome"] == "dry_run"


def test_response_leaks_nothing(authed_client, client):
    live = mint(authed_client, type="url", label="SECRET-LABEL-xyz")
    retired = mint(authed_client, type="url")
    authed_client.delete(f"/api/deception/canaries/{retired['id']}")
    decoy = mint(authed_client, type="honeytoken_address", address=DECOY)
    responses = [client.get(f"/v1/canary/{t}") for t in
                 (token_of(live), token_of(retired), "unknown-token-abc", "x" * 200, "AAAAAAAAAAAAAAAAAAAAAA")]

    def shape(r):
        return r.status_code, r.content, {k: v for k, v in r.headers.items() if k.lower() != "date"}

    assert len({repr(shape(r)) for r in responses}) == 1
    first = responses[0]
    assert first.headers["content-type"] == "image/gif" and len(first.content) == 42
    for needle in (b"SECRET-LABEL", b"canary", b"cordon", b"{", decoy["plant_value"].encode()):
        assert needle not in first.content.lower()
    assert "no-store" in first.headers["cache-control"] and first.headers["referrer-policy"] == "no-referrer"
    assert "set-cookie" not in first.headers
    assert client.head(f"/v1/canary/{token_of(live)}").status_code == 200


def test_honeytoken_token_answers_like_unknown(authed_client, client, db_session):
    decoy = mint(authed_client, type="honeytoken_address", address=DECOY)
    row = db_session.get(Canary, uuid.UUID(decoy["id"]))
    r = client.get(f"/v1/canary/{row.token}")
    assert r.status_code == 200 and r.headers["content-type"] == "image/gif"
    db_session.refresh(row)
    assert row.trip_count == 0


def test_trip_endpoint_is_rate_limited_with_a_bare_429(authed_client, client):
    c = mint(authed_client, type="url")
    # One bucket per IP across all tokens: rotating tokens doesn't reset it.
    codes = [client.get(f"/v1/canary/{token_of(c) if i % 2 else f'guess{i}'}").status_code for i in range(31)]
    assert codes[:30] == [200] * 30 and codes[30] == 429
    over = client.get("/v1/canary/unknown")
    assert over.status_code == 429 and over.content == b""


def test_inventory_is_never_public(authed_client, client):
    mint(authed_client, type="url")
    for path in ("/v1/canary", "/v1/canary/", "/v1/canaries", "/v1/canary/a/b"):
        assert client.get(path).status_code == 404, path
    assert client.post("/v1/canary/anything").status_code == 405
    assert client.delete("/v1/canary/anything").status_code == 405
    assert client.get("/api/deception/canaries").status_code == 401
    assert "/v1/canary/{token}" not in client.get("/openapi.json").text


def test_alert_email_is_throttled_and_storage_is_capped(authed_client, client, db_session, monkeypatch):
    monkeypatch.setattr(settings, "canary_max_trips_per_hour", 3)
    c = mint(authed_client, type="url")
    for _ in range(5):
        client.get(f"/v1/canary/{token_of(c)}", headers={"User-Agent": "Slackbot-LinkExpanding 1.0"})
    db_session.expire_all()
    row = db_session.get(Canary, uuid.UUID(c["id"]))
    assert row.trip_count == 5
    trips = db_session.query(CanaryTrip).filter_by(canary_id=row.id).all()
    assert len(trips) == 3 and all(t.automated for t in trips)
    assert len(events(db_session, "canary_tripped")) == 3
    assert len(events(db_session, "canary_trip_storage_capped")) == 1
    assert len(events(db_session, "canary_alert_sent")) == 1
    assert db_session.query(Notification).filter(Notification.title.like("Canary tripped:%")).count() == 1


# ---- honeytoken addresses and canary credentials in mail -------------------------------------------


@pytest.mark.parametrize("where", ["to", "cc"])
def test_mail_to_a_decoy_forces_a_max_severity_case_and_alerts(authed_client, db_session, where):
    decoy = mint(authed_client, type="honeytoken_address", address=DECOY, label="Billing decoy")
    raw = raw_email(**({"to": DECOY} if where == "to" else {"cc": DECOY}), body="Lunch on Friday?")
    res = upload(authed_client, raw)
    assert res["score"] == 100 and res["verdict"] == "malicious"
    case = db_session.get(Case, uuid.UUID(str(res["id"])))
    assert "HONEYTOKEN_RECIPIENT" in {i["id"] for i in case.indicators}

    [row] = authed_client.get("/api/deception/canaries").json()["canaries"]
    assert row["id"] == decoy["id"] and row["trip_count"] == 1
    assert row["trips"][0]["source"] == "email" and row["trips"][0]["case_id"] == str(case.id)
    assert row["trips"][0]["detail"]["from"] == "mallory@evil.example"
    note = db_session.query(Notification).filter(Notification.case_id == case.id,
                                                 Notification.title == "Decoy tripped: Billing decoy").one()
    assert "maximum-severity" in note.body
    assert events(db_session, "honeytoken_hit") and events(db_session, "canary_alert_sent")


def test_mail_not_to_a_decoy_is_scored_normally(authed_client):
    mint(authed_client, type="honeytoken_address", address=DECOY)
    res = upload(authed_client, raw_email(to="owner@example.com", body="Lunch on Friday?"))
    assert res["score"] < 100 and res["verdict"] == "safe"


def test_canary_credential_in_mail_is_max_severity(authed_client, db_session):
    cred = mint(authed_client, type="cred_string", cred_format="aws", label="backup keys")
    key = cred["plant_value"].split("aws_access_key_id = ")[1].split("\n")[0]
    res = upload(authed_client, raw_email(body=f"found these, enjoy:\n{key}\n"))
    assert res["score"] == 100 and res["verdict"] == "malicious"
    case = db_session.get(Case, uuid.UUID(str(res["id"])))
    ind = next(i for i in case.indicators if i["id"] == "CANARY_CREDENTIAL_SEEN")
    assert key not in " ".join(ind["evidence"])
    assert events(db_session, "canary_credential_seen")


def test_retired_decoy_no_longer_matches(authed_client):
    d = mint(authed_client, type="honeytoken_address", address=DECOY)
    authed_client.delete(f"/api/deception/canaries/{d['id']}")
    assert upload(authed_client, raw_email(to=DECOY))["score"] < 100


def _deliver_to_decoy(gmail: FakeGmail) -> str:
    mid = new_id()
    subject, sender = "Quick question", "Mallory <mallory@evil.example>"
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = sender, DECOY, subject
    m["Message-ID"] = f"<m{mid}@evil.example>"
    m.set_content("Are you free for a call this week?")
    gmail.messages[mid] = {"raw": bytes(m).decode(), "from": "mallory@evil.example", "subject": subject,
                           "labels": {"INBOX"}}
    return mid


def test_d7_quarantines_mail_to_a_decoy_through_the_signed_path(setup, db_session):
    app_client, ex, gmail = setup
    mint(app_client, type="honeytoken_address", address=DECOY)
    mid = _deliver_to_decoy(gmail)
    body = ex.inbound(mid).json()
    assert body["score"] == 100 and body["gate"]["passed"] is True
    assert body["gate"]["checks"] == [{"id": "honeytoken_recipient", "label": "Sent to a Cordon decoy address", "ok": True}]
    assert body["directive"]["gmail_message_id"] == mid and body["directive"]["sig"]
    assert ex.execute(body["directive"]) == "executed"
    assert gmail.messages[mid]["labels"] == {"Cordon Quarantine"}
    assert events(db_session, "honeytoken_hit")


def test_d7_off_alerts_but_does_not_move(authed_client, db_session):
    assert authed_client.put("/api/remediation/mailbox", json={"mailbox_address": OWNER_MAILBOX}).status_code == 200
    mint(authed_client, type="honeytoken_address", address=DECOY)
    ex, gmail = FakeExecutor(key_client(authed_client), FakeGmail()), None
    gmail = ex.gmail
    mid = _deliver_to_decoy(gmail)
    body = ex.inbound(mid).json()
    assert body["gate"]["passed"] is True and body["directive"] is None
    assert any("not enabled" in w for w in body["withheld"])
    assert db_session.query(MailboxAction).count() == 0
    assert events(db_session, "honeytoken_hit") and events(db_session, "canary_alert_sent")


# ---- account isolation --------------------------------------------------------------------------


def test_accounts_are_isolated(authed_client, db_session):
    c = mint(authed_client, type="honeytoken_address", address=DECOY)
    other = _client_for(_create_account_and_user(db_session, email="b-admin@other.example", account_name="B"))
    assert other.get("/api/deception/canaries").json()["canaries"] == []
    assert other.delete(f"/api/deception/canaries/{c['id']}").status_code == 404
    assert other.get(f"/api/deception/canaries/{c['id']}/document").status_code == 404
    assert upload(other, raw_email(to=DECOY))["score"] < 100
