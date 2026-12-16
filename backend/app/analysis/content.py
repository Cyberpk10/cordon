"""Low-confidence content assessment for a clean result. Pure.

A Safe verdict is only meaningful if there was something to assess. Two cases where it
isn't, reported alongside the verdict (never replacing it, so the verdict bands, D7, counts
and dashboards are unchanged):

- "insufficient": headers only, or a fragment of a few words, with no links, attachments or
  images. Cordon can't call this clean; it asks for the full message source.
- "image_not_read": the message is carried by an image (app.indicators.image_only) and OCR is
  off or read nothing, so the actual content was never checked.

Only ever set when the verdict is Safe: a Suspicious/Malicious verdict already stands on what
was found.
"""

from __future__ import annotations

from app.channels.message import Channel, Message
from app.indicators.content_shape import INSUFFICIENT_MAX_WORDS, readable_text, real_links, word_count
from app.models.schemas import Indicator, Verdict

INSUFFICIENT = "insufficient"
IMAGE_NOT_READ = "image_not_read"

MESSAGES = {
    INSUFFICIENT: "Insufficient content to assess. Provide the full message source (the .eml or "
    "\"Show original\" text) for a real verdict.",
    IMAGE_NOT_READ: "The message content is an image Cordon could not read, so this clean result "
    "has low confidence. Treat it with caution.",
}


def assess_content(email: Message, indicators: list[Indicator], verdict: Verdict) -> str | None:
    if verdict != Verdict.SAFE or email.channel != Channel.EMAIL:
        return None
    if any(i.id == "IMAGE_ONLY_BODY" for i in indicators):
        return None if email.ocr_text else IMAGE_NOT_READ
    if email.attachments or email.images or email.remote_image_count or real_links(email):
        return None
    words = word_count(readable_text(email)) + word_count(email.subject or "")
    if word_count(readable_text(email)) < INSUFFICIENT_MAX_WORDS and words < INSUFFICIENT_MAX_WORDS * 2:
        return INSUFFICIENT
    return None
