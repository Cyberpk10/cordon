"""AUTH_PASS_ORIGIN_ANOMALY: authenticated mail from the sender's domain, submitted from a
network that domain has never used.

SPF/DKIM/DMARC passing proves the message came through the domain's own mail system, which
is exactly what a compromised mailbox produces. This compares where it was submitted from
(X-Originating-IP, else the earliest external Received hop) with the netblocks the domain's
prior trusted mail came from (app.sender_baseline.domain_origin). Example: sde.dk mail
normally leaves from 185.19.x, and this one was submitted from 185.92.25.137.

Supporting signal: 10 points (Safe band alone; people travel and change ISPs). It escalates in
combination: app.indicators.combinations treats it as a hijacked-sender signal next to a lure,
and as the third signal of IMAGE_LURE_COMBINATION; app.indicators.account_takeover counts it
as an anomaly. Header IPs below the receiver can be forged, but only to ADD this finding to
mail that already authenticated as the domain, never to lower a score.

No established domain baseline means no finding.
"""

from __future__ import annotations

from app.channels.message import Channel, Message
from app.indicators.base import make_indicator
from app.models.schemas import Indicator, Severity
from app.sender_baseline.domain_origin import OriginAnomaly, assess_origin
from app.sender_baseline.signals import extract_signals
from app.sender_history.aggregation import SenderHistorySnapshot

INDICATOR_ID = "AUTH_PASS_ORIGIN_ANOMALY"
SCORE = 10
NEW_COUNTRY_BONUS = 5


def assess(email: Message, history: SenderHistorySnapshot | None) -> OriginAnomaly | None:
    if email.channel != Channel.EMAIL or history is None or history.domain_origin_baseline is None:
        return None
    signals = extract_signals(email)
    if signals is None or signals.from_domain != history.domain_origin_baseline.domain:
        return None
    return assess_origin(signals.origin_ip, signals.origin_country, signals.auth_pass, history.domain_origin_baseline)


def evaluate(email: Message, sender_history: SenderHistorySnapshot | None = None) -> list[Indicator]:
    anomaly = assess(email, sender_history)
    if anomaly is None:
        return []
    domain = sender_history.domain_origin_baseline.domain  # type: ignore[union-attr]
    return [
        make_indicator(
            id=INDICATOR_ID,
            category="sender",
            title="Authenticated sender, unusual origin network",
            description=(
                f"The message passed authentication as {domain}, but it was submitted from "
                f"{anomaly.origin_ip}, a network {domain}'s mail has not come from before. "
                "Consistent with a compromised mailbox being used from elsewhere; on its own it "
                "can also be travel or a new provider."
            ),
            evidence=["Authentication: passed as the sender's domain", *anomaly.evidence(domain)],
            severity=Severity.MEDIUM,
            score=SCORE + (NEW_COUNTRY_BONUS if anomaly.new_country else 0),
        )
    ]
