"""Pure tests for D7 campaign indicators and Gmail search predicates."""

from __future__ import annotations

import re

import pytest

from app.indicators.campaign_indicators import (
    MAX_PREDICATES,
    PREDICATE_RE,
    build_predicates,
    extract,
    predicates_for_indicator,
    subject_fingerprint,
    subject_words,
)
from app.investigation.artifacts import safe_attachment_name
from app.sender_baseline.loader import FREE_MAIL_DOMAINS

SHA = "ab" * 32


def test_extract_normalizes_and_dedupes():
    pairs = extract(
        from_addr="Security@Login.Paypa1-Secure.com",
        subject="RE: Invoice #4471 overdue",
        artifacts={"link_hrefs": ["HTTP://Evil.Example/Pay/", "http://evil.example/Pay", "javascript:alert(1)"],
                   "link_domains": ["evil.example", "evil.example"],
                   "attachment_sha256s": [SHA, "not-a-hash"]},
    )
    assert ("from_addr", "security@login.paypa1-secure.com") in pairs
    assert ("sender_domain", "paypa1-secure.com") in pairs
    assert ("url", "http://evil.example/Pay") in pairs and len([p for p in pairs if p[0] == "url"]) == 1
    assert [p for p in pairs if p[0] == "url_domain"] == [("url_domain", "evil.example")]
    assert [p for p in pairs if p[0] == "attachment_sha256"] == [("attachment_sha256", SHA)]
    # Same subject fingerprint across numbering and reply prefixes.
    assert ("subject_fp", subject_fingerprint("Invoice #9902 overdue!")) in pairs


def test_extract_tolerates_missing_and_hostile_fields():
    assert extract(from_addr=None, subject=None, artifacts=None) == []
    pairs = extract(from_addr='"x" <evil@a.b> OR in:anywhere', subject="hi", artifacts={"link_domains": [5, "x y"]})
    assert pairs == []  # not a clean address, subject too short, no valid domains


def test_predicates_all_match_the_strict_pattern_and_are_capped():
    preds = build_predicates(
        from_addr="security@paypa1-secure.com", subject="Urgent: your PayPal account will be suspended",
        url_domains=["paypa1-secure.com", "evil.example", "other.example", "third.example"],
        attachment_names=["invoice.html"],
    )
    assert len(preds) == MAX_PREDICATES
    assert all(PREDICATE_RE.match(p["query"]) for p in preds)
    assert preds[0] == {"kind": "from_addr", "query": 'from:"security@paypa1-secure.com"'}
    assert {"kind": "subject", "query": "subject:(urgent paypal account suspended)"} in preds


@pytest.mark.parametrize("domain", sorted(FREE_MAIL_DOMAINS)[:5])
def test_free_mail_domain_is_never_a_whole_domain_predicate(domain):
    preds = build_predicates(from_addr=f"attacker@{domain}", excluded_domains=FREE_MAIL_DOMAINS)
    assert preds == [{"kind": "from_addr", "query": f'from:"attacker@{domain}"'}]


def test_own_domain_own_address_shared_hosts_and_ip_literals_excluded():
    preds = build_predicates(
        from_addr="owner@acme.com", sender_domain="acme.com",
        url_domains=["acme.com", "bit.ly", "drive.google.com", "10.0.0.1", "tenant.sharepoint.com"],
        excluded_domains=frozenset({"acme.com"}), excluded_addresses=frozenset({"owner@acme.com"}),
    )
    assert preds == []


@pytest.mark.parametrize("subject", [
    'Verify OR in:anywhere {label:inbox} "now" -from:me',
    "account) OR (in:trash AND has:attachment",
    "Ünïcödé révérifiez votre compte maintenant",
    'subject:(x) from:"a@b.c"',
])
def test_hostile_subjects_produce_no_operators(subject):
    words = subject_words(subject)
    assert all(re.fullmatch(r"[a-z]{3,20}", w) for w in words)
    for p in build_predicates(subject=subject):
        assert PREDICATE_RE.match(p["query"])
        assert not re.search(r"\bOR\b|\bAND\b|in:|label:|has:|[{}\"]|-from", p["query"].removeprefix("subject:"))


def test_subject_needs_three_distinctive_words():
    assert subject_words("Re: hello") == []
    assert subject_words("Please update your information") == []  # all stopwords but none left
    assert subject_words("Wire transfer approval needed") == ["wire", "transfer", "approval", "needed"]


def test_attachment_names_are_sanitized():
    assert safe_attachment_name('in"voice OR x.html') == "invoiceORx.html"
    assert safe_attachment_name("../../etc/passwd") is None  # no extension left after cleaning
    assert safe_attachment_name("a.b") == "a.b"
    assert build_predicates(attachment_names=['in"voice OR x.html']) == [
        {"kind": "attachment_name", "query": 'filename:"invoiceORx.html"'}]


def test_predicates_for_indicator_kinds():
    assert predicates_for_indicator("from_addr", "x@bad.example") == [
        {"kind": "from_addr", "query": 'from:"x@bad.example"'}]
    assert predicates_for_indicator("sender_domain", "Bad.Example") == [
        {"kind": "sender_domain", "query": "from:bad.example"}]
    assert predicates_for_indicator("url", "https://login.bad.example/x?y=1") == [
        {"kind": "url_domain", "query": '"login.bad.example"'}]
    assert predicates_for_indicator("subject_fp", "abc") == []
    assert predicates_for_indicator("attachment_sha256", SHA) == []
    assert predicates_for_indicator("sender_domain", "gmail.com", excluded_domains=FREE_MAIL_DOMAINS) == []
