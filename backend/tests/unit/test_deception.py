"""Deception layer, pure parts: token/value shapes, bot detection, decoy documents, the
indicator rule, the max-severity score override and the D7 honeytoken gate path."""

from __future__ import annotations

import io
import re
import zipfile

from app.channels.message import Message
from app.deception import decoy_doc
from app.deception import tokens as T
from app.indicators import deception as rule
from app.indicators.base import make_indicator
from app.models.schemas import Severity
from app.remediation_d7.gate import evaluate_gate
from app.scoring.risk_engine import compute_score, fuse
from app.sender_history.aggregation import SenderHistorySnapshot

URL = "https://api.example.test/v1/canary/tok123"


def test_tokens_are_128_bit_and_unique():
    toks = {T.new_token() for _ in range(500)}
    assert len(toks) == 500
    assert all(len(t) >= 21 and re.fullmatch(r"[A-Za-z0-9_-]+", t) for t in toks)


def test_fake_aws_keypair_shape_and_randomness():
    pairs = [T.fake_aws_keypair() for _ in range(200)]
    assert all(T.AWS_KEY_RE.match(k) for k, _ in pairs)
    assert all(len(s) == 40 and re.fullmatch(r"[A-Za-z0-9/+]{40}", s) for _, s in pairs)
    assert len({k for k, _ in pairs}) == 200


def test_api_token_shape():
    t = T.fake_api_token()
    assert re.fullmatch(r"sk_live_[A-Za-z0-9]{32}", t)


def test_credential_snippets_embed_the_trip_url():
    key, secret = T.fake_aws_keypair()
    aws = T.credential_snippet("aws", key, secret, URL)
    assert key in aws and secret in aws and f"endpoint_url = {URL}" in aws
    api = T.credential_snippet("api_token", "sk_live_x", None, URL)
    assert "API_TOKEN=sk_live_x" in api and URL in api


def test_plus_address_suggestion():
    s = T.suggest_plus_address("Owner+old@Example.com")
    assert re.fullmatch(r"owner\+[a-z]+\d{3}@example\.com", s)
    assert T.suggest_plus_address("not-an-address") is None


def test_bot_detection():
    assert T.looks_automated("Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)")
    assert T.looks_automated("facebookexternalhit/1.1")
    assert T.looks_automated("curl/8.4.0")
    assert not T.looks_automated("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120 Safari/537.36")
    assert not T.looks_automated(None)


def test_docx_links_the_trip_url_externally_and_has_no_code():
    data = decoy_doc.build_docx(URL, "Q4 payroll.docx")
    z = zipfile.ZipFile(io.BytesIO(data))
    names = set(z.namelist())
    assert {"[Content_Types].xml", "word/document.xml", "word/_rels/document.xml.rels"} <= names
    rels = z.read("word/_rels/document.xml.rels").decode()
    assert f'Target="{URL}"' in rels and 'TargetMode="External"' in rels and "relationships/image" in rels
    assert "attachedTemplate" not in rels
    doc = z.read("word/document.xml").decode()
    assert 'r:link="rIdImg1"' in doc and "r:embed" not in doc
    assert not any("vba" in n.lower() or n.endswith(".bin") for n in names)


def test_html_decoy_is_a_pixel_and_no_script():
    html = decoy_doc.build_html(URL, "creds.html").decode()
    assert f'<img src="{URL}"' in html and "<script" not in html.lower()


def _snap(**kw) -> SenderHistorySnapshot:
    return SenderHistorySnapshot(**kw)


def test_rule_matches_to_cc_and_delivery_headers_case_insensitively():
    decoys = frozenset({"owner+billing123@example.com"})
    for msg in (
        Message(to_addresses=["Owner+Billing123@Example.com"]),
        Message(cc_addresses=["owner+billing123@example.com"]),
        Message(delivery_addresses=["owner+billing123@example.com"]),
    ):
        [ind] = rule.evaluate(msg, _snap(decoy_addresses=decoys))
        assert ind.id == rule.HONEYTOKEN_RECIPIENT and ind.score == 100
    assert rule.evaluate(Message(to_addresses=["owner@example.com"]), _snap(decoy_addresses=decoys)) == []


def test_rule_finds_canary_credential_and_masks_it_in_evidence():
    key = "AKIAABCDEFGHIJKLMNOP"
    [ind] = rule.evaluate(Message(body_text=f"here are the keys {key}"), _snap(canary_secrets=frozenset({key})))
    assert ind.id == rule.CANARY_CREDENTIAL_SEEN
    assert key not in " ".join(ind.evidence)


def test_no_decoys_no_findings():
    assert rule.evaluate(Message(to_addresses=["a@b.c"], body_text="AKIA"), _snap()) == []
    assert rule.evaluate(Message(to_addresses=["a@b.c"]), None) == []


def test_deception_finding_forces_max_score_regardless_of_ml_and_llm():
    hit = make_indicator(id=rule.HONEYTOKEN_RECIPIENT, category="deception", title="t", description="d",
                         evidence=[], severity=Severity.HIGH, score=100)
    assert compute_score([hit], ml_probability=0.0, llm_intent_risk=0) == 100
    score, verdict = fuse([hit], ml_probability=0.0)
    assert (score, verdict.value) == (100, "malicious")


def test_gate_honeytoken_path_skips_floor_and_corroboration():
    passed = evaluate_gate(verdict="malicious", rule_score=60, synthesis=None, floor=95, honeytoken=True)
    assert passed.passed and passed.as_dict()["checks"] == [
        {"id": "honeytoken_recipient", "label": "Sent to a Cordon decoy address", "ok": True}]
    normal = evaluate_gate(verdict="malicious", rule_score=60, synthesis=None, floor=95)
    assert not normal.passed
    assert not evaluate_gate(verdict="suspicious", rule_score=60, synthesis=None, floor=95, honeytoken=True).passed
