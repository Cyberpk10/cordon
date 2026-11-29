"""Signed single-message directives. Pure.

A directive names exactly ONE Gmail message id, the sender+subject fingerprint the add-on
computed when it read that message, the label, the mailbox, a nonce and an expiry, signed with
HMAC-SHA256 under settings.d7_directive_secret.

The signature covers SIGNED_FIELDS joined by "\n" in that order, so the add-on can recompute it
in Apps Script with the same secret (a script property) and refuse anything Cordon didn't sign
before it touches the mailbox. The add-on also echoes the directive back on /claim and /result,
where the server verifies it again and matches every field, nonce included, against the stored
row. There is no list or query form of a directive.
"""

from __future__ import annotations

import hashlib
import hmac
import re

FIELDS = ("id", "kind", "gmail_message_id", "fingerprint", "label", "nonce", "expires_at", "mailbox")
# The signed message, in this exact order; Code.gs (verifySignature_) must match it.
SIGNED_FIELDS = ("id", "gmail_message_id", "kind", "label", "fingerprint", "expires_at", "mailbox")
# Gmail API message ids are lowercase hex (16 today); allow a little headroom, nothing else.
GMAIL_ID_RE = re.compile(r"^[0-9a-f]{10,32}$")
FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")


def canonical(d: dict) -> bytes:
    """No signed field may contain a newline, or two different directives could share a message."""
    parts = [d[k] for k in SIGNED_FIELDS]
    if any(not isinstance(p, str) or "\n" in p for p in parts):
        raise ValueError("signed directive fields must be strings without newlines")
    return "\n".join(parts).encode("utf-8")


def sign(d: dict, secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), canonical(d), hashlib.sha256).hexdigest()


def build(fields: dict, secret: str) -> dict:
    d = {k: fields[k] for k in FIELDS}
    return {**d, "sig": sign(d, secret)}


def verify(d: dict, secret: str) -> bool:
    if not secret or not isinstance(d, dict) or set(d) != set(FIELDS) | {"sig"}:
        return False
    if not all(isinstance(d[k], str) and "\n" not in d[k] for k in FIELDS + ("sig",)):
        return False
    return hmac.compare_digest(sign(d, secret), d["sig"])
