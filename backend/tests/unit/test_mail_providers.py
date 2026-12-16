"""Known mail-provider infrastructure is labeled as the provider, not a country, in the email
sender-IP display. Display only: never read by scoring."""

from __future__ import annotations

import ast
from pathlib import Path

from app.analysis.email_pipeline import run_email_pipeline
from app.analysis.sender_ip import build_sender_ip_info
from app.geo import mail_providers
from app.geo.ip_context import describe_ip
from app.geo.mail_providers import mail_provider_for
from app.parsing.eml_parser import parse_eml

M365_IPV6 = "2a01:111:f403:c200::3"
M365_IPV4 = "40.107.22.91"
GOOGLE_IP = "209.85.220.41"
PUBLIC_IP = "185.92.25.137"  # an ordinary hosting IP, no provider


def _email(spf_ip: str, originating: str | None = None) -> bytes:
    lines = [
        f"Received: from mail.example.org (mail.example.org [{spf_ip}]) by mx.ourcompany.example; "
        "Mon, 14 Dec 2026 09:12:44 +0000",
        "Authentication-Results: mx.ourcompany.example; spf=pass smtp.mailfrom=example.org "
        "smtp.remote-ip=" + spf_ip,
        f"Received-SPF: pass (mx.ourcompany.example) client-ip={spf_ip};",
    ]
    if originating:
        lines.append(f"X-Originating-IP: [{originating}]")
    lines += ["From: someone@example.org", "To: me@ourcompany.example", "Subject: Quarterly figures",
              "", "Please find the quarterly figures attached as discussed on Monday's call.", ""]
    return "\n".join(lines).encode()


def test_lookup_covers_the_big_providers():
    assert mail_provider_for(M365_IPV6) == "Microsoft 365 mail infrastructure"
    assert mail_provider_for(M365_IPV4) == "Microsoft 365 mail infrastructure"
    assert mail_provider_for(GOOGLE_IP) == "Google mail infrastructure"
    assert mail_provider_for("54.240.8.1") == "Amazon SES mail infrastructure"
    assert mail_provider_for("167.89.1.1") == "SendGrid mail infrastructure"
    assert mail_provider_for(PUBLIC_IP) is None
    assert mail_provider_for("8.8.8.8") is None  # Google, but not mail infrastructure
    assert mail_provider_for("junk") is None and mail_provider_for(None) is None


def test_m365_sending_ip_shows_the_provider_and_no_country():
    info = build_sender_ip_info(parse_eml(_email(M365_IPV6)))
    ip = info.sending_ip
    assert ip.ip == M365_IPV6 and ip.mail_provider == "Microsoft 365 mail infrastructure"
    assert ip.geo.status == "mail_provider" and ip.geo.country_code is None and ip.geo.country_name is None


def test_google_ip_shows_google():
    info = build_sender_ip_info(parse_eml(_email(GOOGLE_IP)))
    assert info.sending_ip.mail_provider == "Google mail infrastructure"


def test_originating_ip_is_labeled_too():
    info = build_sender_ip_info(parse_eml(_email(PUBLIC_IP, originating=M365_IPV4)))
    assert info.originating_ip.mail_provider == "Microsoft 365 mail infrastructure"
    assert info.originating_ip.geo.country_name is None


def test_an_ordinary_public_ip_still_shows_its_country():
    info = build_sender_ip_info(parse_eml(_email(PUBLIC_IP)))
    assert info.sending_ip.mail_provider is None
    assert info.sending_ip.geo.status == "resolved" and info.sending_ip.geo.country_name


def test_other_ip_views_are_unchanged():
    # Activity-log / incident / early-warning IPs don't opt in: country as before.
    ctx = describe_ip(M365_IPV4)
    assert ctx.mail_provider is None and ctx.geo.status in ("resolved", "unknown")


def test_provider_map_never_changes_the_score(monkeypatch):
    raw = _email(M365_IPV6, originating=M365_IPV4)
    with_map = run_email_pipeline(raw)
    monkeypatch.setattr(mail_providers, "mail_provider_for", lambda ip, path=None: None)
    monkeypatch.setattr("app.geo.ip_context.mail_provider_for", lambda ip, path=None: None)
    without_map = run_email_pipeline(raw)
    assert with_map.sender_ip_info.sending_ip.mail_provider is not None
    assert without_map.sender_ip_info.sending_ip.mail_provider is None
    assert (with_map.score, with_map.verdict) == (without_map.score, without_map.verdict)
    assert [i.model_dump() for i in with_map.indicators] == [i.model_dump() for i in without_map.indicators]
    assert with_map.sender_signals == without_map.sender_signals  # baseline / ATO inputs


def test_no_scoring_module_imports_the_provider_map():
    root = Path(__file__).resolve().parents[2] / "app"
    scoring = [*(root / "indicators").rglob("*.py"), *(root / "scoring").rglob("*.py"),
               *(root / "sender_baseline").rglob("*.py"), root / "analysis" / "email_pipeline.py",
               *(root / "remediation_d7").rglob("*.py")]
    for path in scoring:
        tree = ast.parse(path.read_text())
        names = {
            n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module
        } | {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        assert "app.geo.mail_providers" not in names, path
        assert "app.geo.ip_context" not in names, path
