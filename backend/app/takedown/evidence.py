"""Report content. Pure: no DB, no network.

Every report says plainly that it is an automated abuse report from Cordon and carries a stable
reference. The victim is never disclosed: recipient addresses (To/Cc/Delivered-To, the account's
users) are redacted everywhere, including inside Received headers, and the message body and
attachments are never included.
"""

from __future__ import annotations

import re
from email.parser import BytesHeaderParser
from email.policy import default as default_policy

from app.core.defang import defang_text
from app.takedown.eligibility import BASIS_LABELS, REPORTER_LABELS

REDACTED = "[recipient redacted]"
_ADDR_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_KEEP = ("From", "Reply-To", "Return-Path", "Subject", "Date", "Message-ID", "Authentication-Results", "Received")
_RECIPIENT_HEADERS = ("To", "Cc", "Delivered-To", "X-Original-To", "Bcc")
MAX_HEADER_CHARS = 600
MAX_RECEIVED = 8


def _addresses(value: str) -> set[str]:
    return {a.lower() for a in _ADDR_RE.findall(value or "")}


def sanitized_headers(raw: bytes | None, *, from_addr: str | None, subject: str | None,
                      redact: set[str]) -> list[tuple[str, str]]:
    """Header lines safe to send to a third party. Falls back to the case's From/Subject when the
    raw email has been purged."""
    redact = {a.lower() for a in redact}
    out: list[tuple[str, str]] = []
    if raw:
        try:
            msg = BytesHeaderParser(policy=default_policy).parsebytes(raw)
        except Exception:  # noqa: BLE001 - malformed headers: fall back below
            msg = None
        if msg is not None:
            for h in _RECIPIENT_HEADERS:
                for v in msg.get_all(h) or []:
                    redact |= _addresses(str(v))
            received = 0
            for name, value in msg.items():
                canon = next((k for k in _KEEP if k.lower() == name.lower()), None)
                if canon is None:
                    continue
                if canon == "Received":
                    received += 1
                    if received > MAX_RECEIVED:
                        continue
                text = " ".join(str(value).split())
                # The sender's address is the evidence; recipients never leave Cordon.
                text = _redact_only(text, redact)
                out.append((canon, defang_text(text[:MAX_HEADER_CHARS])))
    if not out:
        if from_addr:
            out.append(("From", defang_text(_redact_only(from_addr, redact))))
        if subject:
            out.append(("Subject", defang_text(subject[:MAX_HEADER_CHARS])))
    return out


def _redact_only(text: str, redact: set[str]) -> str:
    return _ADDR_RE.sub(lambda m: REDACTED if m.group(0).lower() in redact else m.group(0), text)


def _basis_lines(basis: list[str]) -> list[str]:
    return [f"  - {BASIS_LABELS.get(b, b)}" for b in basis]


def render_email(reporter: str, *, url: str, domain: str | None, basis: list[str], verdict: str,
                 score: int, headers: list[tuple[str, str]], ref: str, reply_to: str,
                 registrar: str | None = None, scan_refs: list[str] | None = None) -> tuple[str, str]:
    """(subject, plain-text body) for an email report."""
    shown = defang_text(url)
    if reporter == "registrar":
        subject = f"Abuse report: phishing hosted on {domain}" + (f" (registrar: {registrar})" if registrar else "")
    else:
        subject = f"Phishing URL report: {shown}"
    lines = [
        "This is an automated abuse report from Cordon, an email-security service, sent on behalf",
        "of one of its customers after a phishing email was confirmed malicious.",
        "",
        f"Phishing URL (defanged): {shown}",
    ]
    if reporter in ("phishtank", "apwg"):
        # These desks parse URLs out of reports automatically; the defanged form above is for people.
        lines.append(f"Phishing URL (live; do not visit): {url}")
    if domain:
        lines.append(f"Domain: {domain}")
    lines += [
        "",
        f"Cordon verdict: {verdict} (risk score {score}/100, rules-based, high confidence)",
        "Why this URL is reported:",
        *_basis_lines(basis),
    ]
    if scan_refs:
        lines += ["", "Independent scan reports:", *[f"  - {r}" for r in scan_refs]]
    lines += ["", "Headers of the phishing email (recipient addresses redacted; body not included):"]
    lines += [f"  {k}: {v}" for k, v in headers] or ["  (not available)"]
    if reporter == "registrar":
        lines += [
            "",
            "We ask that you review this domain under your abuse policy. Cordon has not contacted",
            "the domain or its hosting; this report is our only action.",
        ]
    lines += [
        "",
        f"Reference: {ref}",
        f"Replies: {reply_to}" if reply_to else "",
        f"Reported to: {REPORTER_LABELS.get(reporter, reporter)}",
        "-- ",
        "Cordon automated abuse reporting. Reports are rate-limited and deduplicated; if this",
        "report is mistaken, reply and we will review it.",
    ]
    return subject, "\n".join(lines)


def webrisk_body(url: str, basis: list[str]) -> dict:
    """Request body for Web Risk projects.uris.submit (v1)."""
    return {
        "submission": {"uri": url},
        "threatInfo": {
            "abuseType": "SOCIAL_ENGINEERING",
            "threatConfidence": {"level": "HIGH"},
            "threatJustification": {
                "labels": ["AUTOMATED_REPORT"],
                "comments": ["Automated report from Cordon: " + "; ".join(BASIS_LABELS.get(b, b) for b in basis)],
            },
        },
        "threatDiscovery": {"platform": "OTHER"},
    }
