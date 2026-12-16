"""RECIPIENT_ANOMALY: the addressing looks like bulk scam mail. Supporting signal only.

- A To/Cc address whose top-level domain doesn't exist (checked against a bundled copy of the
  IANA root-zone list, app/indicators/data/iana_tlds.txt; no network). Scam kits fill To with
  a junk placeholder ("aa@info.orh") and send the real recipients as BCC. 5 points.
- The protected mailbox (Delivered-To / X-Original-To) is in neither To nor Cc: delivered as
  BCC. Every newsletter and mailing list does this, so it's recorded as evidence only, 0
  points, and never counts toward a combination.

Never sets a verdict: 5 points is deep inside the Safe band.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from app.channels.message import Channel, Message
from app.indicators.base import make_indicator
from app.models.schemas import Indicator, Severity
from app.sender_history.aggregation import SenderHistorySnapshot

INDICATOR_ID = "RECIPIENT_ANOMALY"
MALFORMED_SCORE = 5
MALFORMED_EVIDENCE_PREFIX = "Invalid recipient domain"

_TLD_FILE = Path(__file__).parent / "data" / "iana_tlds.txt"


@lru_cache(maxsize=1)
def _tlds() -> frozenset[str]:
    try:
        lines = _TLD_FILE.read_text(encoding="utf-8").splitlines()
    except OSError:
        return frozenset()  # no list: never flag (fail soft, never a false positive)
    return frozenset(line.strip().lower() for line in lines if line.strip() and not line.startswith("#"))


def invalid_tld(address: str) -> bool:
    tlds = _tlds()
    if not tlds or "@" not in address:
        return False
    host = address.rsplit("@", 1)[-1].strip().strip(">").rstrip(".").lower()
    if not host or "." not in host:
        return True  # "user@localhost"-style: no domain at all
    tld = host.rsplit(".", 1)[-1]
    if tld.startswith("xn--"):
        return tld not in tlds
    return tld not in tlds


def malformed_recipients(email: Message) -> list[str]:
    return [a for a in [*email.to_addresses, *email.cc_addresses] if invalid_tld(a)]


def evaluate(email: Message, sender_history: SenderHistorySnapshot | None = None) -> list[Indicator]:
    if email.channel != Channel.EMAIL:
        return []
    malformed = malformed_recipients(email)
    visible = {a.lower() for a in [*email.to_addresses, *email.cc_addresses]}
    delivered = sorted({a.lower() for a in email.delivery_addresses})
    bcc = bool(delivered) and not any(a in visible for a in delivered)
    if not malformed and not bcc:
        return []
    evidence = [f"{MALFORMED_EVIDENCE_PREFIX}: {a} (no such top-level domain)" for a in malformed[:3]]
    if bcc:
        evidence.append("Delivered as BCC: the receiving mailbox is not in To or Cc")
    return [
        make_indicator(
            id=INDICATOR_ID,
            category="recipient",
            title="Unusual recipient addressing",
            description=(
                "The visible recipients look like a bulk scam send: "
                + ("a To/Cc address on a domain that cannot exist" if malformed else "")
                + (" and " if malformed and bcc else "")
                + ("the mailbox was BCC'd" if bcc else "")
                + ". A supporting signal only."
            ),
            evidence=evidence,
            severity=Severity.LOW,
            score=MALFORMED_SCORE if malformed else 0,
        )
    ]
