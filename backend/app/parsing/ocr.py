"""Optional OCR of the images an email carries (ENABLE_IMAGE_OCR, off by default).

An image-only scam ("FAST FUND ( BIS AID )" with the whole pitch in one inline picture) has
no text for the rules to read. With OCR on, the text in those images is extracted here and
joins the text the indicator rules see (app.parsing.eml_parser).

Fail-soft like every optional feature: the flag off, pytesseract or Pillow not installed, the
tesseract binary missing, a corrupt image, a timeout: each just yields no text, never an
error. Bounded: at most `image_ocr_max_images` images, each at most `image_ocr_max_bytes`,
each with a tesseract timeout, and Pillow's decompression-bomb guard on. Images are attacker
data; nothing here executes them, and OCR output is only ever read as untrusted text.
"""

from __future__ import annotations

import io
import logging

from app.core.config import settings

logger = logging.getLogger(__name__)

OCR_MARKER = "[Text read from images]"
_MAX_PIXELS = 25_000_000  # Pillow raises DecompressionBombError above 2x this
_MAX_TEXT_CHARS = 5000


def _engine():
    """(pytesseract, PIL.Image) or None when OCR can't run here."""
    try:
        import pytesseract  # type: ignore[import-not-found]
        from PIL import Image
    except ImportError:
        return None
    try:
        pytesseract.get_tesseract_version()
    except Exception:  # noqa: BLE001 - binary missing or unusable
        return None
    Image.MAX_IMAGE_PIXELS = _MAX_PIXELS
    return pytesseract, Image


def extract_text(payloads: list[bytes]) -> str:
    """OCR text from image payloads, or "" when OCR is off or unavailable. Never raises."""
    if not settings.enable_image_ocr or not payloads:
        return ""
    engine = _engine()
    if engine is None:
        logger.info("Image OCR is enabled but pytesseract/tesseract is not available; skipping")
        return ""
    pytesseract, Image = engine
    texts: list[str] = []
    for payload in payloads[: max(0, settings.image_ocr_max_images)]:
        if not payload or len(payload) > settings.image_ocr_max_bytes:
            continue
        try:
            with Image.open(io.BytesIO(payload)) as img:
                img.load()
                text = pytesseract.image_to_string(
                    img.convert("L"), timeout=settings.image_ocr_timeout_seconds
                )
        except Exception:  # noqa: BLE001 - corrupt image, bomb guard, timeout: no text
            continue
        text = " ".join(text.split())
        if text:
            texts.append(text)
    return "\n".join(texts)[:_MAX_TEXT_CHARS]
