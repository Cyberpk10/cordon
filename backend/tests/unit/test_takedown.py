"""Takedown reporting: pure eligibility rules, evidence templating and RDAP parsing."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

import httpx
import respx

from app.takedown import eligibility as el
from app.takedown import evidence, rdap

NOW = datetime(2026, 12, 9, tzinfo=timezone.utc)


# ---- confirmed -----------------------------------------------------------------------------------


def test_confirmed_requires_malicious_rules_and_confidence():
    assert el.confirmed(verdict="malicious", rules=90, confidence_level="high", threshold="high")[0]
    assert not el.confirmed(verdict="suspicious", rules=50, confidence_level="high", threshold="high")[0]
    ok, why = el.confirmed(verdict="malicious", rules=90, confidence_level="medium", threshold="high")
    assert not ok and "below the high threshold" in why
    assert el.confirmed(verdict="malicious", rules=90, confidence_level="medium", threshold="medium")[0]
    assert not el.confirmed(verdict="malicious", rules=90, confidence_level=None, threshold="medium")[0]


def test_llm_or_scanner_points_cannot_confirm():
    # score 70 = 45 rules + 10 LLM + 15 detonation: malicious overall, but not on the rules alone.
    rules = el.rules_score(70, 10, 15)
    ok, why = el.confirmed(verdict="malicious", rules=rules, confidence_level="high", threshold="high")
    assert rules == 45 and not ok and "rules alone" in why


# ---- candidates + basis --------------------------------------------------------------------------


def test_candidate_filtering():
    hrefs = ["https://login.paypa1-secure.com/verify?id=1", "https://bit.ly/abc", "https://drive.google.com/x",
             "mailto:x@y.z", "javascript:alert(1)", "https://intranet.acme.com/", "https://gmail.com/x",
             "https://login.paypa1-secure.com/verify?id=1#frag"]
    out, excluded = el.candidate_urls(hrefs, frozenset({"acme.com", "gmail.com"}))
    assert out == ["https://login.paypa1-secure.com/verify?id=1"]
    reasons = dict(excluded)
    assert "shared host" in reasons["https://bit.ly/abc"]
    assert "shared host" in reasons["https://drive.google.com/x"]
    assert "own or a free-mail" in reasons["https://intranet.acme.com"]


def test_basis_rules():
    url = "https://login.paypa1-secure.com/verify"
    looks = el.lookalike_domains([{"id": "LOOKALIKE_DOMAIN", "evidence": ["Domain: paypa1-secure.com", "Mimics: paypal.com"]},
                                  {"id": "URGENCY_LANGUAGE", "evidence": ["Domain: other.com"]}])
    assert looks == frozenset({"paypa1-secure.com"})
    assert el.basis_for(url, detonation_verdicts={}, intel_url_hit=False, lookalikes=looks) == [el.BASIS_LOOKALIKE]
    assert el.basis_for("https://www.paypal.com/legal", detonation_verdicts={}, intel_url_hit=False,
                        lookalikes=looks) == []
    assert el.basis_for(url, detonation_verdicts={url: "malicious"}, intel_url_hit=True, lookalikes=frozenset()) == [
        el.BASIS_DETONATION, el.BASIS_THREAT_INTEL]
    assert el.basis_for(url, detonation_verdicts={url: "suspicious"}, intel_url_hit=False, lookalikes=frozenset()) == []


def test_registrar_guard():
    assert el.registrar_allowed([el.BASIS_LOOKALIKE], None, NOW, 90)[0]
    assert el.registrar_allowed([el.BASIS_DETONATION], NOW - timedelta(days=5), NOW, 90)[0]
    ok, why = el.registrar_allowed([el.BASIS_DETONATION], NOW - timedelta(days=4000), NOW, 90)
    assert not ok and "established" in why
    assert not el.registrar_allowed([el.BASIS_THREAT_INTEL], None, NOW, 90)[0]


# ---- evidence ------------------------------------------------------------------------------------


def _raw() -> bytes:
    m = EmailMessage()
    m["From"] = "PayPal <security@paypa1-secure.com>"
    m["To"] = "victim@acme.com"
    m["Cc"] = "boss@acme.com"
    m["Delivered-To"] = "victim@acme.com"
    m["Subject"] = "Verify at https://login.paypa1-secure.com now"
    m["Received"] = "from mx.evil (1.2.3.4) by mx.acme.com for <victim@acme.com>; Tue, 8 Dec 2026"
    m["Message-ID"] = "<abc@paypa1-secure.com>"
    m.set_content("SECRET BODY CONTENT with the victim's account number 12345")
    return bytes(m)


def test_headers_redact_recipients_and_drop_body():
    headers = evidence.sanitized_headers(_raw(), from_addr=None, subject=None, redact={"other.user@acme.com"})
    names = [k for k, _ in headers]
    assert "To" not in names and "Cc" not in names and "Delivered-To" not in names
    flat = "\n".join(f"{k}: {v}" for k, v in headers)
    assert "victim@acme.com" not in flat and evidence.REDACTED in flat  # inside Received
    assert "security@paypa1-secure.com" in flat
    assert "SECRET BODY" not in flat
    assert "hxxps://login[.]paypa1-secure[.]com" in flat


def test_headers_fall_back_when_raw_purged():
    assert evidence.sanitized_headers(None, from_addr="a@evil.example", subject="Hi", redact=set()) == [
        ("From", "a@evil.example"), ("Subject", "Hi")]


def test_render_email_identifies_itself_and_defangs():
    headers = evidence.sanitized_headers(_raw(), from_addr=None, subject=None, redact=set())
    subject, text = evidence.render_email(
        "registrar", url="https://login.paypa1-secure.com/verify", domain="paypa1-secure.com",
        basis=[el.BASIS_LOOKALIKE], verdict="malicious", score=97, headers=headers, ref="cordon-takedown-1",
        reply_to="abuse@cordon.test", registrar="Example Registrar")
    assert subject == "Abuse report: phishing hosted on paypa1-secure.com (registrar: Example Registrar)"
    assert "automated abuse report from Cordon" in text
    assert "hxxps://login[.]paypa1-secure[.]com/verify" in text
    assert "https://login.paypa1-secure.com" not in text  # registrar copy is defanged only
    assert "victim@acme.com" not in text and "SECRET BODY" not in text
    assert "Reference: cordon-takedown-1" in text and "abuse@cordon.test" in text
    _, apwg = evidence.render_email("apwg", url="https://login.paypa1-secure.com/verify", domain="paypa1-secure.com",
                                    basis=[el.BASIS_LOOKALIKE], verdict="malicious", score=97, headers=headers,
                                    ref="r", reply_to="x@y.z")
    assert "Phishing URL (live; do not visit): https://login.paypa1-secure.com/verify" in apwg


def test_webrisk_body():
    body = evidence.webrisk_body("https://evil.example/x", [el.BASIS_DETONATION])
    assert body["submission"] == {"uri": "https://evil.example/x"}
    assert body["threatInfo"]["abuseType"] == "SOCIAL_ENGINEERING"


# ---- RDAP ----------------------------------------------------------------------------------------

BOOT = {"services": [[["com", "net"], ["https://rdap.verisign.example/com/v1/"]], [["io"], ["http://insecure.example/"]]]}


def _vcard(**fields):
    return ["vcard", [["version", {}, "text", "4.0"]] + [[k, {}, "text", v] for k, v in fields.items()]]


def test_parse_bootstrap_https_only():
    assert rdap.parse_bootstrap(BOOT) == {"com": "https://rdap.verisign.example/com/v1/",
                                          "net": "https://rdap.verisign.example/com/v1/"}


def test_abuse_email_nested_under_registrar():
    data = {"entities": [{"roles": ["registrar"], "vcardArray": _vcard(fn="Example Registrar"),
                          "entities": [{"roles": ["abuse"], "vcardArray": _vcard(email="Abuse@Registrar.Example")}]}],
            "events": [{"eventAction": "registration", "eventDate": "2026-11-30T10:00:00Z"}]}
    assert rdap.find_abuse_email(data) == "abuse@registrar.example"
    assert rdap.registration_date(data) == datetime(2026, 11, 30, 10, tzinfo=timezone.utc)


@respx.mock
def test_lookup_follows_registrar_link():
    rdap.reset()
    respx.get(rdap.BOOTSTRAP_URL).mock(return_value=httpx.Response(200, json=BOOT))
    respx.get("https://rdap.verisign.example/com/v1/domain/paypa1-secure.com").mock(return_value=httpx.Response(200, json={
        "entities": [{"roles": ["registrar"], "vcardArray": _vcard(fn="Example Registrar")}],
        "links": [{"rel": "related", "type": "application/rdap+json",
                   "href": "https://rdap.registrar.example/domain/paypa1-secure.com"}],
        "events": [{"eventAction": "registration", "eventDate": "2026-12-01T00:00:00Z"}]}))
    respx.get("https://rdap.registrar.example/domain/paypa1-secure.com").mock(return_value=httpx.Response(200, json={
        "entities": [{"roles": ["abuse"], "vcardArray": _vcard(email="abuse@registrar.example")}]}))
    r = rdap.lookup("paypa1-secure.com")
    assert (r.registrar, r.abuse_email, r.error) == ("Example Registrar", "abuse@registrar.example", None)
    assert r.registered_at.date().isoformat() == "2026-12-01"
    rdap.reset()


@respx.mock
def test_lookup_missing_contact_and_unknown_tld():
    rdap.reset()
    respx.get(rdap.BOOTSTRAP_URL).mock(return_value=httpx.Response(200, json=BOOT))
    respx.get("https://rdap.verisign.example/com/v1/domain/nocontact.com").mock(
        return_value=httpx.Response(200, json={"entities": []}))
    assert rdap.lookup("nocontact.com").abuse_email is None
    respx.get("https://rdap.verisign.example/com/v1/domain/gone.com").mock(return_value=httpx.Response(404))
    assert rdap.lookup("gone.com").error == "not_registered"
    respx.get("https://rdap.verisign.example/com/v1/domain/flaky.com").mock(return_value=httpx.Response(503))
    assert rdap.lookup("flaky.com").error == "lookup_failed"
    assert rdap.lookup("example.zz").error == "no_rdap_server"
    assert rdap.lookup("example.io").error == "no_rdap_server"  # http-only server refused
    rdap.reset()
