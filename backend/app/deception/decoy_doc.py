"""Decoy documents that phone home when opened. Pure (bytes in memory, stdlib only).

docx: a normal-looking Word document whose body holds a tiny linked (not embedded) picture: an
image relationship with TargetMode="External" pointing at the trip URL. Word and LibreOffice
fetch it on open. Office's Protected View blocks external content for downloaded files until
"Enable editing" is clicked, so a document opened only in Protected View won't trip.

html: a page with a 1x1 image from the trip URL; trips when opened in a browser or previewer.

Nothing in either file runs code: no macros, no scripts, no fields."""

from __future__ import annotations

import io
import zipfile
from html import escape as html_escape
from xml.sax.saxutils import escape as xml_escape

_CONTENT_TYPES = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>
</Types>"""

_ROOT_RELS = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>
</Relationships>"""

_IMAGE_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/image"


def _doc_rels(url: str) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        f'<Relationship Id="rIdImg1" Type="{_IMAGE_REL}" Target="{xml_escape(url, {chr(34): "&quot;"})}" '
        'TargetMode="External"/></Relationships>'
    )


def _document(title: str, lines: list[str]) -> str:
    paras = "".join(f"<w:p><w:r><w:t xml:space=\"preserve\">{xml_escape(t)}</w:t></w:r></w:p>" for t in lines)
    # A 1x1 EMU-sized inline picture whose blip is linked (r:link), not embedded (r:embed).
    picture = (
        "<w:p><w:r><w:drawing>"
        '<wp:inline distT="0" distB="0" distL="0" distR="0"><wp:extent cx="9525" cy="9525"/>'
        '<wp:docPr id="1" name="Picture 1"/>'
        '<a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
        '<a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">'
        '<pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture">'
        '<pic:nvPicPr><pic:cNvPr id="0" name="logo.png"/><pic:cNvPicPr/></pic:nvPicPr>'
        '<pic:blipFill><a:blip r:link="rIdImg1"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>'
        '<pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="9525" cy="9525"/></a:xfrm>'
        '<a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr>'
        "</pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>"
    )
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
        'xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing">'
        f"<w:body><w:p><w:pPr><w:pStyle w:val=\"Title\"/></w:pPr><w:r><w:t>{xml_escape(title)}</w:t></w:r></w:p>"
        f"{picture}{paras}<w:sectPr/></w:body></w:document>"
    )


def _core(title: str) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/">'
        f"<dc:title>{xml_escape(title)}</dc:title><dc:creator>Finance</dc:creator></cp:coreProperties>"
    )


def _title_from(filename: str) -> str:
    stem = filename.rsplit(".", 1)[0].replace("_", " ").replace("-", " ").strip()
    return stem[:80] or "Confidential"


_BODY = [
    "CONFIDENTIAL. Internal use only.",
    "This document contains account credentials and payment details for the systems listed below.",
    "Do not forward outside the finance team.",
]


def build_docx(url: str, filename: str) -> bytes:
    title = _title_from(filename)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", _CONTENT_TYPES)
        z.writestr("_rels/.rels", _ROOT_RELS)
        z.writestr("word/document.xml", _document(title, _BODY))
        z.writestr("word/_rels/document.xml.rels", _doc_rels(url))
        z.writestr("docProps/core.xml", _core(title))
    return buf.getvalue()


def build_html(url: str, filename: str) -> bytes:
    title = html_escape(_title_from(filename))
    body = "".join(f"<p>{html_escape(t)}</p>" for t in _BODY)
    return (
        "<!doctype html><html><head><meta charset=\"utf-8\">"
        f"<title>{title}</title></head><body><h1>{title}</h1>"
        f"<img src=\"{html_escape(url)}\" width=\"1\" height=\"1\" alt=\"\">{body}</body></html>"
    ).encode("utf-8")


def build(fmt: str, url: str, filename: str) -> tuple[bytes, str]:
    if fmt == "html":
        return build_html(url, filename), "text/html; charset=utf-8"
    return build_docx(url, filename), "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
