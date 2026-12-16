"""End to end through /api/analyze: the image-only advance-fee attack, with and without the
sender domain's history, the benign image newsletter, and sparse input."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app.db.models import SenderObservation
from tests.conftest import FIXTURES_DIR

ATTACK = "advance_fee_image_only_bis_aid.eml"
NEWSLETTER = "benign_image_newsletter.eml"


def _post(client, name: str) -> dict:
    raw = (FIXTURES_DIR / name).read_bytes()
    resp = client.post("/api/analyze", files={"file": (name, raw, "message/rfc822")})
    assert resp.status_code == 200, resp.text
    return resp.json()


def _ids(body: dict) -> set[str]:
    return {i["id"] for i in body["indicators"]}


def _seed_sde_history(db, account_id) -> None:
    """Five weeks of ordinary, authenticated sde.dk mail from its own 185.19.x relays."""
    now = datetime.now(timezone.utc)
    for i in range(5):
        db.add(SenderObservation(
            account_id=account_id, from_addr="nrt@sde.dk", from_domain="sde.dk",
            content_hash=f"seed-{i}", observed_at=now - timedelta(days=7 * (i + 1)),
            message_hour_utc=9, sending_ip="185.19.134.21", sending_country="DK",
            country_source="spf_client_ip", sending_provider="sde.dk", return_path_domain="sde.dk",
            auth_pass=True, verdict="safe", origin_netblock="185.19.0.0/16",
            sending_netblock="185.19.0.0/16", origin_country="DK",
        ))
    db.commit()


def test_attack_with_domain_history_is_malicious_with_all_three_signals(authed_client, db_session, test_account):
    _seed_sde_history(db_session, test_account.account.id)
    body = _post(authed_client, ATTACK)
    assert body["verdict"] == "malicious", (body["score"], _ids(body))
    assert {"IMAGE_ONLY_BODY", "ADVANCE_FEE_LURE", "AUTH_PASS_ORIGIN_ANOMALY"} <= _ids(body)
    assert body["content_assessment"] is None


def test_attack_on_a_fresh_account_is_still_malicious(authed_client):
    body = _post(authed_client, ATTACK)
    assert body["verdict"] == "malicious"
    assert {"IMAGE_ONLY_BODY", "ADVANCE_FEE_LURE", "RECIPIENT_ANOMALY"} <= _ids(body)
    assert "AUTH_PASS_ORIGIN_ANOMALY" not in _ids(body)


def test_benign_image_newsletter_stays_clean(authed_client):
    body = _post(authed_client, NEWSLETTER)
    assert body["verdict"] == "safe", (body["score"], _ids(body))
    assert body["content_assessment"] is None


def test_observation_records_origin_netblocks(authed_client, db_session, test_account):
    _post(authed_client, ATTACK)
    row = (
        db_session.query(SenderObservation)
        .filter(SenderObservation.account_id == test_account.account.id, SenderObservation.from_addr == "nrt@sde.dk")
        .one()
    )
    assert row.origin_netblock == "185.92.0.0/16" and row.sending_netblock == "185.19.0.0/16"


def test_headers_only_paste_is_insufficient_and_shown_on_the_case(authed_client):
    resp = authed_client.post(
        "/api/analyze/text", json={"raw_text": "From: someone@example.com\nSubject: hi\n\n"}
    )
    body = resp.json()
    assert body["verdict"] == "safe" and body["content_assessment"] == "insufficient"
    detail = authed_client.get(f"/api/cases/{body['id']}").json()
    assert detail["content_assessment"] == "insufficient"
