"""Image-only advance-fee scams from authenticated (compromised) senders.

Regression for a real miss: "FAST FUND ( BIS AID )" from a fully authenticated nrt@sde.dk
mailbox, the scam in one inline image, no text, no links, SPF/DKIM/DMARC pass: scored Safe.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta
from email.message import EmailMessage

import pytest

from app.analysis.content import IMAGE_NOT_READ, INSUFFICIENT, assess_content
from app.channels.message import InlineImage, Link, Message
from app.core.config import settings
from app.indicators import advance_fee, combinations, content_shape, image_only, recipient_anomaly
from app.indicators.engine import run_indicators
from app.models.schemas import Indicator, Severity, Verdict
from app.parsing import ocr
from app.parsing.eml_parser import parse_eml
from app.scoring.risk_engine import fuse
from app.sender_baseline.domain_origin import (
    DomainOriginRow,
    assess_origin,
    build_domain_origin_baseline,
    netblock,
)
from app.sender_history.aggregation import empty_sender_history
from tests.conftest import FIXTURES_DIR

ATTACK = "advance_fee_image_only_bis_aid.eml"
NEWSLETTER = "benign_image_newsletter.eml"
T0 = datetime(2026, 11, 1, 9, 0)


def _ids(indicators) -> set[str]:
    return {i.id for i in indicators}


def _load(name: str) -> Message:
    return parse_eml((FIXTURES_DIR / name).read_bytes())


def _sde_baseline(n: int = 4, netblocks=("185.19.0.0/16",), malicious: int = 0):
    rows = [
        DomainOriginRow(T0 + timedelta(days=i), netblocks[i % len(netblocks)], "185.19.0.0/16", "DK", True, "safe")
        for i in range(n)
    ]
    rows += [DomainOriginRow(T0, "185.92.0.0/16", None, "DK", True, "malicious") for _ in range(malicious)]
    return build_domain_origin_baseline("sde.dk", rows)


def _ind(id_: str, score: float = 0) -> Indicator:
    return Indicator(id=id_, category="x", title=id_, description="", evidence=[id_], severity=Severity.LOW, score=score)


# ---- parsing --------------------------------------------------------------------------------


def test_parser_now_keeps_inline_images_as_metadata():
    email = _load(ATTACK)
    assert len(email.images) == 1 and email.images[0].inline and email.images[0].size_bytes > 5000
    assert email.attachments == []  # an inline image is not an attachment
    assert email.links == []


def test_remote_tracking_pixels_are_not_images():
    m = EmailMessage()
    m["From"] = "a@b.com"
    m.set_content("x")
    m.add_alternative(
        '<img src="https://t.example/p.gif" width="1" height="1"><img src="https://cdn.example/hero.jpg">',
        subtype="html",
    )
    assert parse_eml(bytes(m)).remote_image_count == 1


# ---- banners + IMAGE_ONLY_BODY --------------------------------------------------------------


def test_external_sender_banners_are_not_readable_content():
    text = (
        "CAUTION: This email originated from outside of the organization. Do not click links or "
        "open attachments unless you recognize the sender and know the content is safe.\n"
        "You don't often get email from nrt@sde.dk. Learn why this is important\n[EXTERNAL]"
    )
    assert content_shape.word_count(content_shape.strip_banners(text)) == 0
    # A real sentence that merely mentions "external" survives.
    assert "external auditors" in content_shape.strip_banners("Our external auditors arrive Monday.")


def _image_email(body: str = "", links: int = 0, image_bytes: int = 30_000) -> Message:
    return Message(
        from_address="x@corp.example",
        body_text=body,
        images=[InlineImage("image/png", image_bytes, inline=True)],
        links=[Link(f"l{i}", f"https://corp.example/{i}", "corp.example") for i in range(links)],
    )


def test_image_only_fires_for_banner_plus_picture_and_scores_nothing():
    found = image_only.evaluate(_image_email("CAUTION: This email originated from outside of the organization."))
    assert [i.id for i in found] == ["IMAGE_ONLY_BODY"] and found[0].score == 0


@pytest.mark.parametrize(
    "email",
    [
        _image_email(image_bytes=900),  # a logo / spacer, not a message
        _image_email(links=3),  # a link-led mail with a header image
        _image_email(" ".join(["word"] * 25)),  # real text with a picture
        Message(from_address="x@corp.example", body_text=""),  # no image at all
    ],
)
def test_image_only_gates(email):
    assert image_only.evaluate(email) == []


# ---- ADVANCE_FEE_LURE ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "subject,body,expected",
    [
        ("FAST FUND ( BIS AID )", "", True),
        ("Re: estate", "You are the next of kin to the deceased.", True),
        ("Approval", "Release of your compensation fund is pending a small fee.", True),
        ("Grant program", "Your inheritance and the grant are both waiting.", True),  # 2 generic terms
        ("Benefits", "Your compensation review is next week.", False),  # 1 generic term
        ("Invoice", "Please pay the amount of $1,500 by Friday.", False),
        ("Grants newsletter", "We published a new article about research grants.", False),
    ],
)
def test_advance_fee_lexicon(subject, body, expected):
    email = Message(from_address="x@y.com", subject=subject, body_text=body)
    assert bool(advance_fee.evaluate(email)) is expected


def test_advance_fee_alone_stays_safe():
    score, verdict = fuse(advance_fee.evaluate(Message(subject="FAST FUND ( BIS AID )")))
    assert verdict == Verdict.SAFE and score == advance_fee.SCORE


# ---- RECIPIENT_ANOMALY ----------------------------------------------------------------------


def test_malformed_recipient_tld():
    assert recipient_anomaly.invalid_tld("aa@info.orh")
    assert not recipient_anomaly.invalid_tld("aa@info.org")
    assert not recipient_anomaly.invalid_tld("someone@sde.dk")
    found = recipient_anomaly.evaluate(Message(to_addresses=["aa@info.orh"]))
    assert found[0].score == recipient_anomaly.MALFORMED_SCORE


def test_bcc_only_is_evidence_with_no_points():
    found = recipient_anomaly.evaluate(
        Message(to_addresses=["list@news.example.com"], delivery_addresses=["me@example.com"])
    )
    assert found[0].score == 0 and "BCC" in found[0].evidence[0]
    assert recipient_anomaly.evaluate(Message(to_addresses=["me@example.com"], delivery_addresses=["me@example.com"])) == []


# ---- sender-domain origin baseline ----------------------------------------------------------


def test_netblock():
    assert netblock("185.92.25.137") == "185.92.0.0/16"
    assert netblock("2001:4860:1234:5678::1") == "2001:4860:1234::/48"
    assert netblock("10.0.0.1") is None and netblock("junk") is None


def test_origin_anomaly_needs_an_established_trusted_baseline():
    base = _sde_baseline()
    assert base.status == "established" and "185.19.0.0/16" in base.known_netblocks
    hit = assess_origin("185.92.25.137", "DK", True, base)
    assert hit is not None and hit.origin_netblock == "185.92.0.0/16" and not hit.new_country
    assert assess_origin("185.19.134.77", "DK", True, base) is None  # its own network
    assert assess_origin("185.92.25.137", "DK", False, base) is None  # unauthenticated: other rules
    assert assess_origin("185.92.25.137", "DK", True, _sde_baseline(n=2)) is None  # not established
    assert assess_origin("185.92.25.137", "DK", True, None) is None


def test_origin_baseline_anti_poisoning():
    # Malicious mail from the attacker's network never makes it "known".
    base = _sde_baseline(malicious=2)
    assert "185.92.0.0/16" not in base.known_netblocks
    # One trusted sighting isn't enough either.
    rows = [DomainOriginRow(T0 + timedelta(days=i), "185.19.0.0/16", None, "DK", True, "safe") for i in range(4)]
    rows.append(DomainOriginRow(T0 + timedelta(days=5), "185.92.0.0/16", None, "DK", True, "safe"))
    assert "185.92.0.0/16" not in build_domain_origin_baseline("sde.dk", rows).known_netblocks


# ---- combinations: the false-positive guard -------------------------------------------------


def test_no_single_new_signal_sets_a_verdict():
    for ind in [
        _ind("IMAGE_ONLY_BODY", 0),
        _ind("ADVANCE_FEE_LURE", 8),
        _ind("AUTH_PASS_ORIGIN_ANOMALY", 15),
        _ind("RECIPIENT_ANOMALY", 5),
    ]:
        assert fuse([ind, *combinations.evaluate([ind])])[1] == Verdict.SAFE


def test_image_plus_lure_is_suspicious_and_a_third_signal_makes_it_malicious():
    pair = [_ind("IMAGE_ONLY_BODY", 0), _ind("ADVANCE_FEE_LURE", 8)]
    assert fuse([*pair, *combinations.evaluate(pair)])[1] == Verdict.SUSPICIOUS
    for third in [_ind("AUTH_PASS_ORIGIN_ANOMALY", 10), _ind("RECIPIENT_ANOMALY", 5), _ind("AUTH_SPF_FAIL", 15)]:
        found = [*pair, third]
        assert fuse([*found, *combinations.evaluate(found)])[1] == Verdict.MALICIOUS


def test_bcc_never_corroborates():
    found = [_ind("IMAGE_ONLY_BODY", 0), _ind("ADVANCE_FEE_LURE", 8), _ind("RECIPIENT_ANOMALY", 0)]
    combo = [i for i in combinations.evaluate(found) if i.id == combinations.IMAGE_LURE_ID]
    assert combo[0].score == combinations.IMAGE_LURE_PAIR_BONUS


def test_origin_anomaly_with_a_lure_is_a_hijacked_sender_combination():
    found = [_ind("ADVANCE_FEE_LURE", 8), _ind("AUTH_PASS_ORIGIN_ANOMALY", 10)]
    assert "LURE_COMBINATION" in _ids(combinations.evaluate(found))


# ---- the regression fixture -----------------------------------------------------------------


def test_real_attack_is_malicious_on_a_fresh_account():
    found = run_indicators(_load(ATTACK))
    score, verdict = fuse(found)
    assert verdict == Verdict.MALICIOUS, (score, _ids(found))
    assert {"IMAGE_ONLY_BODY", "ADVANCE_FEE_LURE", "RECIPIENT_ANOMALY", "IMAGE_LURE_COMBINATION"} <= _ids(found)
    assert "AUTH_PASS_ORIGIN_ANOMALY" not in _ids(found)  # no history: never invented


def test_real_attack_with_sde_dk_history_fires_all_three_named_signals():
    history = replace(empty_sender_history(), domain_origin_baseline=_sde_baseline())
    found = run_indicators(_load(ATTACK), history)
    assert {"IMAGE_ONLY_BODY", "ADVANCE_FEE_LURE", "AUTH_PASS_ORIGIN_ANOMALY"} <= _ids(found)
    origin = next(i for i in found if i.id == "AUTH_PASS_ORIGIN_ANOMALY")
    assert any("185.92.25.137" in e for e in origin.evidence)
    assert fuse(found)[1] == Verdict.MALICIOUS


def test_benign_image_newsletter_stays_clean_even_with_its_own_history():
    email = _load(NEWSLETTER)
    found = run_indicators(email)
    assert fuse(found)[1] == Verdict.SAFE, _ids(found)
    assert not {"IMAGE_ONLY_BODY", "ADVANCE_FEE_LURE", "IMAGE_LURE_COMBINATION"} & _ids(found)
    assert assess_content(email, found, Verdict.SAFE) is None


def test_image_only_flyer_without_a_lure_is_clean_but_low_confidence():
    email = _load(ATTACK)
    email = replace(email, subject="Hello", to_addresses=["finance@ourcompany.example"])
    found = run_indicators(email)
    score, verdict = fuse(found)
    assert verdict == Verdict.SAFE and "IMAGE_ONLY_BODY" in _ids(found)
    assert assess_content(email, found, verdict) == IMAGE_NOT_READ


# ---- sparse input ---------------------------------------------------------------------------


def test_headers_only_input_is_insufficient_not_confidently_safe():
    email = parse_eml(b"From: someone@example.com\nTo: me@example.com\nSubject: hi\n\n")
    found = run_indicators(email)
    score, verdict = fuse(found)
    assert verdict == Verdict.SAFE and assess_content(email, found, verdict) == INSUFFICIENT


def test_a_real_short_email_is_not_flagged_insufficient():
    email = parse_eml(
        b"From: a@example.com\nSubject: Lunch\n\nAre we still on for lunch on Thursday at noon near "
        b"the office? Let me know if another day works better for you."
    )
    found = run_indicators(email)
    assert assess_content(email, found, fuse(found)[1]) is None


def test_content_assessment_only_applies_to_safe():
    email = parse_eml(b"From: a@example.com\n\n")
    assert assess_content(email, [], Verdict.SUSPICIOUS) is None


# ---- OCR ------------------------------------------------------------------------------------


def test_ocr_off_or_unavailable_is_a_silent_no_op(monkeypatch):
    assert ocr.extract_text([b"\x89PNG..."]) == ""  # flag off (default)
    monkeypatch.setattr(settings, "enable_image_ocr", True)
    monkeypatch.setattr(ocr, "_engine", lambda: None)
    assert ocr.extract_text([b"\x89PNG..."]) == ""


def test_ocr_text_is_read_by_the_rules_but_not_counted_as_body(monkeypatch):
    monkeypatch.setattr(settings, "enable_image_ocr", True)
    monkeypatch.setattr(ocr, "extract_text", lambda payloads: "BIS AID: FAST FUND release, contact the claims agent")
    raw = (FIXTURES_DIR / ATTACK).read_bytes().replace(b"FAST FUND ( BIS AID )", b"Hello")
    monkeypatch.setattr("app.parsing.eml_parser.ocr_extract_text", ocr.extract_text)
    email = parse_eml(raw)
    assert email.ocr_text and email.subject == "Hello"
    found = run_indicators(email)
    assert {"IMAGE_ONLY_BODY", "ADVANCE_FEE_LURE", "IMAGE_LURE_COMBINATION"} <= _ids(found)
    assert assess_content(email, found, fuse(found)[1]) is None  # content was read


# ---- account takeover: origin anomaly + advance-fee ask -------------------------------------


def test_origin_anomaly_and_fund_lure_feed_account_takeover():
    from app.indicators import account_takeover
    from app.sender_baseline.aggregation import ObservationRow, build_baseline

    rows = [
        ObservationRow(T0 + timedelta(days=i), 9, "DK", "spf_client_ip", "sde.dk", None, "sde.dk", True, "safe")
        for i in range(4)
    ]
    history = replace(
        empty_sender_history(),
        sender_baseline=build_baseline("nrt@sde.dk", rows),
        domain_origin_baseline=_sde_baseline(),
    )
    result = account_takeover.assess(_load(ATTACK), history)
    assert result is not None
    assert "advance_fee" in result.intents
    assert any("New origin network: 185.92.25.137" in a for a in result.anomalies)
