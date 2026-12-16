"""How much readable content an email actually has. Pure helpers shared by
app.indicators.image_only and the pipeline's content assessment (app.analysis.content).

"Readable" is the body a person reads as text: OCR'd image text removed, and the
external-sender banners organisations stamp on inbound mail ("CAUTION: This email originated
from outside of the organization...") stripped, since a banner is the receiving org's text,
not the sender's. An email that is only a banner plus a picture has no readable content.
"""

from __future__ import annotations

import re

from app.channels.message import Message
from app.parsing.ocr import OCR_MARKER

# Banners added by the receiving organisation or its mail provider. Each pattern removes the
# banner sentence(s) only, so a real body that merely mentions "external" is untouched.
_BANNER_PATTERNS = [
    # "CAUTION: This email originated from outside of the organization. Do not click links or
    # open attachments unless you recognize the sender and know the content is safe."
    r"(?:\[?\s*(?:caution|warning|external|attention|notice)\s*\]?\s*[:!-]?\s*)?"
    r"this (?:e-?mail|message) (?:originated|came|was sent|is) from (?:an? )?(?:outside|external)"
    r"[^.\n]*\.?(?:\s*(?:do not|don't|please do not)[^.\n]*\.?)?(?:\s*(?:if|use caution)[^.\n]*\.?)?",
    # Microsoft first-contact safety tip.
    r"you don'?t often get (?:e-?mail|messages?) from \S+?\.?(?=\s|$)(?:\s*learn why this is important\.?)?",
    r"\[?\s*external(?: (?:e-?mail|sender|message))?\s*\]\s*:?",
    r"^\s*(?:caution|warning)\s*[:!-]?\s*external (?:e-?mail|sender|message)[^\n]*$",
]
_BANNER_RE = re.compile("|".join(f"(?:{p})" for p in _BANNER_PATTERNS), re.IGNORECASE | re.MULTILINE)
_WORD_RE = re.compile(r"[^\W\d_]{2,}", re.UNICODE)

# Below this many words the body says nothing on its own.
THIN_BODY_MAX_WORDS = 20
# Below this many words, with no links, images or attachments either, there is nothing to
# assess at all (headers or a fragment).
INSUFFICIENT_MAX_WORDS = 8
# An image smaller than this is a logo, spacer or signature icon, not a message.
SUBSTANTIAL_IMAGE_BYTES = 5 * 1024


def body_without_ocr(email: Message) -> str:
    body = email.body_text or ""
    if email.ocr_text:
        idx = body.find(OCR_MARKER)
        if idx >= 0:
            body = body[:idx]
    return body


def strip_banners(text: str) -> str:
    return _BANNER_RE.sub(" ", text or "")


def readable_text(email: Message) -> str:
    return " ".join(strip_banners(body_without_ocr(email)).split())


def word_count(text: str) -> int:
    return len(_WORD_RE.findall(text or ""))


def substantial_images(email: Message) -> int:
    """Inline/attached images big enough to carry a message, plus remote non-pixel images."""
    return sum(1 for i in email.images if i.size_bytes >= SUBSTANTIAL_IMAGE_BYTES) + email.remote_image_count


def real_links(email: Message) -> int:
    return sum(1 for link in email.links if not link.href.lower().startswith(("mailto:", "tel:", "cid:")))
