"""IMAGE_ONLY_BODY: the message is carried by an image, not text.

Scam mail increasingly puts the whole pitch in one inline picture, so text rules see nothing
and a fully authenticated (compromised) sender sails through. This rule records that shape:
readable body under THIN_BODY_MAX_WORDS words once external-sender banners are removed, at
least one substantial image, and at most two links.

Never scores on its own (0 points): plenty of legitimate mail is a flyer or an invitation
image. It matters only in combination (app.indicators.combinations: with ADVANCE_FEE_LURE),
which is what keeps an image-heavy newsletter clean.
"""

from __future__ import annotations

from app.channels.message import Channel, Message
from app.indicators.base import make_indicator
from app.indicators.content_shape import (
    THIN_BODY_MAX_WORDS,
    readable_text,
    real_links,
    substantial_images,
    word_count,
)
from app.models.schemas import Indicator, Severity
from app.sender_history.aggregation import SenderHistorySnapshot

INDICATOR_ID = "IMAGE_ONLY_BODY"
MAX_LINKS = 2


def evaluate(email: Message, sender_history: SenderHistorySnapshot | None = None) -> list[Indicator]:
    if email.channel != Channel.EMAIL:
        return []
    images = substantial_images(email)
    if not images:
        return []
    words = word_count(readable_text(email))
    links = real_links(email)
    if words >= THIN_BODY_MAX_WORDS or links > MAX_LINKS:
        return []
    evidence = [
        f"Readable body: {words} word(s) after removing external-sender banners",
        f"Images carrying the content: {images}",
        f"Links: {links}",
    ]
    if email.ocr_text:
        evidence.append("Image text was read by OCR and checked by the text rules")
    return [
        make_indicator(
            id=INDICATOR_ID,
            category="content",
            title="Message content is an image, not text",
            description=(
                "The readable body is nearly empty and the message is carried by an image. "
                "Scams use this to hide their wording from text filters. Not suspicious on its "
                "own; it raises the risk only together with a lure."
            ),
            evidence=evidence,
            severity=Severity.LOW,
            score=0,
        )
    ]
