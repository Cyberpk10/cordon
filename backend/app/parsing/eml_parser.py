"""Parses raw .eml bytes into a structured, indicator-engine-friendly representation.

Uses only the Python standard library `email` package — no network access, no live SPF/DKIM/DMARC
verification. Authentication results are read from whatever `Authentication-Results` header(s)
already exist on the message.
"""

from __future__ import annotations

import hashlib

import re
from email import policy
from email.message import Message as EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from urllib.parse import urlsplit

from app.channels.message import Attachment, Channel, InlineImage, Link, Message
from app.indicators.domain_utils import normalize_href
from app.parsing.attachment_inspect import inspect as inspect_attachment
from app.parsing.auth_results import parse_authentication_results
from app.parsing.ocr import OCR_MARKER, extract_text as ocr_extract_text

_URL_RE = re.compile(r"https?://[^\s<>\"'()]+", re.IGNORECASE)

_MACRO_ENABLED_EXTENSIONS = {".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm"}

# Backward-compat alias — every existing indicator/test constructs `ParsedEmail(...)` and
# imports it from this module; Message *is* ParsedEmail generalized to other channels, not a
# separate type, so this alias means none of those call sites need to change.
ParsedEmail = Message


class _LinkExtractor(HTMLParser):
    """Collects (display text, href) pairs from `<a>` tags in an HTML body."""

    def __init__(self) -> None:
        super().__init__()
        self._current_href: str | None = None
        self._current_text: list[str] = []
        self.links: list[tuple[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "a":
            return
        href = next((v for k, v in attrs if k.lower() == "href" and v), None)
        if href:
            self._current_href = href
            self._current_text = []

    def handle_data(self, data: str) -> None:
        if self._current_href is not None:
            self._current_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() != "a" or self._current_href is None:
            return
        text = "".join(self._current_text).strip()
        self.links.append((text, self._current_href))
        self._current_href = None
        self._current_text = []


class _RemoteImageCounter(HTMLParser):
    """Counts <img> tags that load a remote http(s) image and aren't tracking pixels (a
    declared width or height of 2px or less). Inline cid: images are counted from the MIME
    parts instead."""

    def __init__(self) -> None:
        super().__init__()
        self.count = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "img":
            return
        values = {k.lower(): (v or "") for k, v in attrs}
        if not values.get("src", "").lower().startswith(("http://", "https://")):
            return
        for dim in ("width", "height"):
            digits = re.match(r"\s*(\d+)", values.get(dim, ""))
            if digits and int(digits.group(1)) <= 2:
                return
        self.count += 1

    handle_startendtag = handle_starttag


def _count_remote_images(body_html: str) -> int:
    if not body_html:
        return 0
    counter = _RemoteImageCounter()
    try:
        counter.feed(body_html)
        counter.close()
    except Exception:  # noqa: BLE001 - malformed HTML must never break parsing
        pass
    return counter.count


_SKIP_TEXT_TAGS = {"script", "style", "head", "title", "noscript", "template"}
_BLOCK_TAGS = {
    "p", "div", "br", "tr", "li", "ul", "ol", "table", "h1", "h2", "h3", "h4", "h5", "h6",
    "blockquote", "section", "article", "header", "footer", "hr", "pre", "td", "th",
}
_INLINE_WS_RE = re.compile(r"[ \t\f\v\u00a0]+")


class _HtmlTextExtractor(HTMLParser):
    """HTML -> the text a reader sees: script/style/head contents dropped, block elements
    become line breaks, entities decoded. Text inside hidden elements is kept (the text rules
    only add points, so extra text can't lower a score)."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self.parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        if tag in _SKIP_TEXT_TAGS:
            self._skip_depth += 1
        elif tag in _BLOCK_TAGS:
            self.parts.append("\n")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() in _BLOCK_TAGS:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in _SKIP_TEXT_TAGS:
            self._skip_depth = max(0, self._skip_depth - 1)
        elif tag in _BLOCK_TAGS:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if not self._skip_depth:
            self.parts.append(data)


def html_to_text(body_html: str) -> str:
    """Plain text from an HTML body, for HTML-only mail. Never raises."""
    if not body_html:
        return ""
    extractor = _HtmlTextExtractor()
    try:
        extractor.feed(body_html)
        extractor.close()
    except Exception:  # noqa: BLE001 - malformed HTML must never break parsing
        pass
    lines = (_INLINE_WS_RE.sub(" ", line).strip() for line in "".join(extractor.parts).splitlines())
    return "\n".join(line for line in lines if line)


def _domain_of(url: str) -> str | None:
    try:
        netloc = urlsplit(url).netloc
    except ValueError:
        return None
    if not netloc:
        return None
    # Strip userinfo and port.
    netloc = netloc.rsplit("@", 1)[-1]
    netloc = netloc.split(":", 1)[0]
    return netloc.lower() or None


def _extract_links(body_html: str, body_text: str) -> list[Link]:
    links: list[Link] = []
    seen: set[tuple[str, str]] = set()

    if body_html:
        extractor = _LinkExtractor()
        try:
            extractor.feed(body_html)
        except Exception:
            pass
        for display_text, href in extractor.links:
            key = (display_text, href)
            if key in seen:
                continue
            seen.add(key)
            links.append(Link(display_text=display_text, href=href, href_domain=_domain_of(href)))

    # The plain-text alternative usually repeats the HTML links; one entry per URL.
    seen_hrefs = {normalize_href(link.href) for link in links}
    for match in _URL_RE.finditer(body_text):
        url = match.group(0)
        href_key = normalize_href(url)
        if href_key in seen_hrefs:
            continue
        seen_hrefs.add(href_key)
        links.append(Link(display_text=url, href=url, href_domain=_domain_of(url)))

    return links


def _walk_body_and_attachments(
    msg: EmailMessage,
) -> tuple[str, str, list[Attachment], list[InlineImage], list[bytes]]:
    body_text_parts: list[str] = []
    body_html_parts: list[str] = []
    attachments: list[Attachment] = []
    images: list[InlineImage] = []
    image_payloads: list[bytes] = []  # for OCR only; never stored

    for part in msg.walk():
        if part.is_multipart():
            continue

        content_disposition = (part.get_content_disposition() or "").lower()
        content_type = part.get_content_type()
        filename = part.get_filename()

        if content_disposition == "attachment" or (filename and content_disposition != "inline"):
            try:
                payload = part.get_payload(decode=True) or b""
            except Exception:
                payload = b""
            sha = hashlib.sha256(payload).hexdigest() if payload else None
            attachments.append(
                Attachment(
                    filename=filename or "(unnamed)",
                    content_type=content_type,
                    size_bytes=len(payload),
                    inspection=inspect_attachment(filename or "", content_type, payload),
                    sha256=sha,
                )
            )
            if content_type.startswith("image/") and payload:
                images.append(InlineImage(content_type, len(payload), inline=False, sha256=sha))
                image_payloads.append(payload)
            continue

        if content_type.startswith("image/"):
            # An inline (cid:) image. Previously dropped entirely, which is how an email whose
            # whole message is one picture looked empty to every rule.
            try:
                payload = part.get_payload(decode=True) or b""
            except Exception:
                payload = b""
            if payload:
                images.append(
                    InlineImage(content_type, len(payload), inline=True,
                                sha256=hashlib.sha256(payload).hexdigest())
                )
                image_payloads.append(payload)
            continue

        if content_type == "text/plain":
            body_text_parts.append(part.get_content())
        elif content_type == "text/html":
            body_html_parts.append(part.get_content())

    return (
        "\n".join(body_text_parts), "\n".join(body_html_parts), attachments, images, image_payloads
    )


def parse_eml(raw_bytes: bytes) -> ParsedEmail:
    """Parse raw .eml bytes into a ParsedEmail."""
    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)

    headers = {key: str(value) for key, value in msg.items()}

    from_display, from_address = parseaddr(msg.get("From", "") or "")
    reply_to_raw = msg.get("Reply-To", "") or ""
    _, reply_to_address = parseaddr(reply_to_raw)

    to_addresses = [addr for _, addr in getaddresses(msg.get_all("To", []) or []) if addr]
    cc_addresses = [addr for _, addr in getaddresses(msg.get_all("Cc", []) or []) if addr]
    delivery_addresses = [
        addr for name in ("Delivered-To", "X-Original-To")
        for _, addr in getaddresses([str(h) for h in (msg.get_all(name, []) or [])]) if addr
    ]

    auth_result_headers = [str(h) for h in (msg.get_all("Authentication-Results", []) or [])]
    auth_results = parse_authentication_results(auth_result_headers)

    received_headers = [str(h) for h in (msg.get_all("Received", []) or [])]
    originating_ip_header = msg.get("X-Originating-IP")
    # Topmost Received-SPF = the final receiver's own SPF stamp (msg.get returns the first).
    received_spf_header = msg.get("Received-SPF")

    body_text, body_html, attachments, images, image_payloads = _walk_body_and_attachments(msg)
    # Links first, from the real parts: running the plain-text URL scan over text converted
    # from HTML would turn an anchor's visible text ("https://www.paypal.com") into a
    # phantom link.
    links = _extract_links(body_html, body_text)
    if not body_text.strip() and body_html:
        # HTML-only mail: without this every text rule (urgency, credential/payment asks,
        # lure themes) saw an empty body and scored nothing.
        body_text = html_to_text(body_html)
    # Optional OCR (off by default): the image text joins what the text rules read, after a
    # marker. app.indicators.image_only measures the body without it.
    ocr_text = ocr_extract_text(image_payloads)
    if ocr_text:
        body_text = f"{body_text}\n\n{OCR_MARKER}\n{ocr_text}" if body_text.strip() else f"{OCR_MARKER}\n{ocr_text}"

    return ParsedEmail(
        channel=Channel.EMAIL,
        headers=headers,
        from_display=from_display or None,
        from_address=from_address or None,
        reply_to_address=reply_to_address or None,
        to_addresses=to_addresses,
        cc_addresses=cc_addresses,
        delivery_addresses=delivery_addresses,
        subject=msg.get("Subject"),
        date=msg.get("Date"),
        auth_results=auth_results,
        body_text=body_text,
        body_html=body_html,
        links=links,
        attachments=attachments,
        received_headers=received_headers,
        originating_ip_header=str(originating_ip_header) if originating_ip_header else None,
        received_spf_header=str(received_spf_header) if received_spf_header else None,
        images=images,
        remote_image_count=_count_remote_images(body_html),
        ocr_text=ocr_text,
    )


def is_macro_enabled_filename(filename: str) -> bool:
    lowered = filename.lower()
    return any(lowered.endswith(ext) for ext in _MACRO_ENABLED_EXTENSIONS)
