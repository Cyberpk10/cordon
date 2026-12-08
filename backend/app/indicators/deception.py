"""Deception canaries (app.deception): mail sent to one of the account's decoy addresses, or
carrying one of its fake canary credentials.

No legitimate correspondent knows a decoy address, and the credential strings exist only where
an admin planted them, so either is a near-zero-false-positive sign of an attacker (a scraped
or leaked address book, an exfiltrated config file). Both are exact matches against the
account's own rows, never a model judgment, and both force the maximum score
(app.scoring.risk_engine.MAX_SEVERITY_IDS).
"""

from __future__ import annotations

from app.channels.message import Message
from app.indicators.base import make_indicator
from app.models.schemas import Indicator, Severity
from app.sender_history.aggregation import SenderHistorySnapshot

HONEYTOKEN_RECIPIENT = "HONEYTOKEN_RECIPIENT"
CANARY_CREDENTIAL_SEEN = "CANARY_CREDENTIAL_SEEN"
DECEPTION_IDS = frozenset({HONEYTOKEN_RECIPIENT, CANARY_CREDENTIAL_SEEN})


def decoy_recipients(email: Message, decoys: frozenset[str]) -> list[str]:
    """Decoy addresses this message was addressed or delivered to, in first-seen order."""
    if not decoys:
        return []
    seen: list[str] = []
    for addr in [*email.to_addresses, *email.cc_addresses, *email.delivery_addresses]:
        a = (addr or "").strip().lower()
        if a in decoys and a not in seen:
            seen.append(a)
    return seen


def canary_secrets_in(email: Message, secrets: frozenset[str]) -> list[str]:
    if not secrets:
        return []
    haystack = "\n".join([email.subject or "", email.body_text or "", email.body_html or ""])
    return sorted(s for s in secrets if s and s in haystack)


def _mask(secret: str) -> str:
    return secret[:4] + "…" + secret[-4:] if len(secret) > 10 else "…"


def evaluate(email: Message, sender_history: SenderHistorySnapshot | None = None) -> list[Indicator]:
    if sender_history is None:
        return []
    out: list[Indicator] = []
    decoys = decoy_recipients(email, sender_history.decoy_addresses)
    if decoys:
        out.append(make_indicator(
            id=HONEYTOKEN_RECIPIENT,
            category="deception",
            title="Sent to a Cordon decoy address",
            description=(
                "This message was addressed to a honeytoken: a decoy address no real correspondent "
                "knows. Mail to it means the address was harvested or leaked."
            ),
            evidence=[f"Decoy recipient: {a}" for a in decoys],
            severity=Severity.HIGH,
            score=100,
        ))
    found = canary_secrets_in(email, sender_history.canary_secrets)
    if found:
        out.append(make_indicator(
            id=CANARY_CREDENTIAL_SEEN,
            category="deception",
            title="Contains a Cordon canary credential",
            description=(
                "This message contains a fake credential Cordon planted as a canary. It exists only "
                "where it was planted, so seeing it here means that location was read."
            ),
            evidence=[f"Canary credential: {_mask(s)}" for s in found],
            severity=Severity.HIGH,
            score=100,
        ))
    return out
