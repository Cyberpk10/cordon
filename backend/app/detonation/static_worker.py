"""Isolated static attachment analysis. Runs ONLY as a standalone subprocess (see sandbox.py):

    python -I -S -B static_worker.py  < raw .eml bytes  > JSON

Standard library only, no app imports (-S skips site-packages entirely). Before reading a byte of
input it caps its own CPU, memory, open files, file writes and child processes, cuts itself off
from the network (socket creation and DNS raise; on Linux it also tries a fresh, empty network
namespace), and only then parses the email and inspects each attachment. Nothing is executed:
macros, scripts and PDFs are read as data. The parent kills it after a wall-clock timeout.

Output: {"isolation": {...}, "attachments": [{sha256, filename, kind, verdict, behaviors, urls}]}
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import sys

MAX_INPUT = 30 * 1024 * 1024
MAX_ATTACHMENTS = 10
MAX_INNER = 20
MAX_INNER_BYTES = 8 * 1024 * 1024
MAX_URLS = 20


# ---- isolation (runs first) -------------------------------------------------------------------


def _isolate() -> dict:
    info = {"network": "blocked", "netns": "unavailable", "limits": []}
    try:
        import signal

        # With RLIMIT_FSIZE=0 a write must fail with an error, not kill the worker mid-report.
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    except (ImportError, AttributeError, ValueError, OSError):
        pass
    try:
        import resource

        for name, value in (("RLIMIT_CPU", 10), ("RLIMIT_AS", 768 * 1024 * 1024), ("RLIMIT_DATA", 768 * 1024 * 1024),
                            ("RLIMIT_FSIZE", 0), ("RLIMIT_NOFILE", 32), ("RLIMIT_CORE", 0), ("RLIMIT_NPROC", 0)):
            lim = getattr(resource, name, None)
            if lim is None:
                continue
            try:
                resource.setrlimit(lim, (value, value))
                info["limits"].append(name)
            except (ValueError, OSError):
                pass
    except ImportError:
        pass
    if hasattr(os, "unshare") and sys.platform.startswith("linux"):
        try:
            os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNET)
            info["netns"] = "isolated"
        except (OSError, AttributeError):
            pass

    import socket

    def _blocked(*_a, **_k):
        raise OSError("network access is disabled in the Cordon static worker")

    class _NoSocket:
        def __init__(self, *_a, **_k):
            _blocked()

    socket.socket = _NoSocket  # type: ignore[assignment,misc]
    socket.create_connection = _blocked  # type: ignore[assignment]
    socket.getaddrinfo = _blocked  # type: ignore[assignment]
    socket.gethostbyname = _blocked  # type: ignore[assignment]
    socket.socketpair = _blocked  # type: ignore[assignment]
    try:
        import _socket

        _socket.socket = _NoSocket  # type: ignore[assignment,misc]
        _socket.getaddrinfo = _blocked  # type: ignore[assignment]
    except ImportError:
        pass
    return info


# ---- helpers ----------------------------------------------------------------------------------

_URL_RE = re.compile(rb"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{4,500}")
_URL16_RE = re.compile(rb"h\x00t\x00t\x00p\x00s?\x00:\x00/\x00/\x00(?:[\x21-\x7e]\x00){4,300}")

AUTO_EXEC = (b"autoopen", b"document_open", b"workbook_open", b"auto_open", b"autoexec", b"document_close",
             b"autoclose", b"workbook_activate", b"document_new")
DOWNLOAD = (b"urldownloadtofile", b"msxml2.xmlhttp", b"winhttp", b"downloadstring", b"downloadfile",
            b"invoke-webrequest", b"net.webclient", b"bitsadmin", b"certutil", b"xmlhttp", b"start-bitstransfer",
            b"iwr ", b"curl ", b"wget ")
EXECUTE = (b"shell(", b"wscript.shell", b"shell.application", b"createobject(\"wscript", b"powershell",
           b"cmd.exe", b"cmd /c", b"mshta", b"rundll32", b"regsvr32", b"invoke-expression", b"iex(", b"iex ",
           b"frombase64string", b"-encodedcommand", b" -enc ", b"activexobject", b"eval(", b"createprocess",
           b"vba.shell", b"executeglobal")
RISKY_INNER = (".exe", ".scr", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta", ".lnk", ".ps1", ".bat", ".cmd",
               ".iso", ".img", ".msi", ".dll", ".jar", ".com", ".pif", ".cpl")
SCRIPT_EXT = (".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta", ".ps1", ".bat", ".cmd", ".sh")


def _hits(low: bytes, words: tuple[bytes, ...]) -> list[str]:
    return [w.decode().strip() for w in words if w in low]


def _urls(data: bytes) -> list[str]:
    out: list[str] = []
    for m in _URL_RE.finditer(data):
        u = m.group(0).decode("ascii", "ignore").rstrip(".,;:)]'\"")
        if u not in out:
            out.append(u)
    for m in _URL16_RE.finditer(data):
        u = m.group(0).decode("utf-16-le", "ignore").rstrip(".,;:)]'\"")
        if u not in out:
            out.append(u)
    return out[:MAX_URLS]


def _ovba_decompress(data: bytes, start: int) -> bytes:
    """MS-OVBA RLE decompression of a CompressedContainer at data[start] (0x01 signature)."""
    if start >= len(data) or data[start] != 1:
        return b""
    out = bytearray()
    pos = start + 1
    while pos + 2 <= len(data) and len(out) < 2 * 1024 * 1024:
        header = int.from_bytes(data[pos:pos + 2], "little")
        size = (header & 0x0FFF) + 3
        compressed = header & 0x8000
        chunk_end = min(len(data), pos + size)
        pos += 2
        if (header >> 12) & 0x7 != 0b011:
            break
        chunk_start = len(out)
        if not compressed:
            out += data[pos:pos + 4096]
            pos += 4096
            continue
        while pos < chunk_end:
            flags = data[pos]
            pos += 1
            for bit in range(8):
                if pos >= chunk_end:
                    break
                if not flags & (1 << bit):
                    out.append(data[pos])
                    pos += 1
                else:
                    if pos + 2 > len(data):
                        return bytes(out)
                    token = int.from_bytes(data[pos:pos + 2], "little")
                    pos += 2
                    d = len(out) - chunk_start
                    bits = max((d - 1).bit_length(), 4) if d > 1 else 4
                    length_mask = 0xFFFF >> bits
                    offset = (token >> (16 - bits)) + 1
                    length = (token & length_mask) + 3
                    src = len(out) - offset
                    if src < 0:
                        return bytes(out)
                    for i in range(length):
                        out.append(out[src + i])
    return bytes(out)


def _vba_source(blob: bytes) -> bytes:
    """Best-effort VBA source from an OLE/vbaProject.bin blob: decompress at every compressed
    container that starts with an 'Attribute' line (the same heuristic olevba falls back to)."""
    out = bytearray()
    for m in re.finditer(rb"\x00Attribut[^e]", blob):
        start = m.start() - 3
        if start >= 0:
            out += _ovba_decompress(blob, start) + b"\n"
        if len(out) > 4 * 1024 * 1024:
            break
    return bytes(out)


# ---- per-type analysis ------------------------------------------------------------------------


def _analyze_vba(blob: bytes, behaviors: list[str]) -> str:
    src = _vba_source(blob)
    low = (src or blob).lower()
    auto, dl, ex = _hits(low, AUTO_EXEC), _hits(low, DOWNLOAD), _hits(low, EXECUTE)
    behaviors.append("Contains VBA macros")
    if auto:
        behaviors.append("Macro runs automatically on open (" + ", ".join(auto[:3]) + ")")
    if dl:
        behaviors.append("Macro downloads content (" + ", ".join(dl[:3]) + ")")
    if ex:
        behaviors.append("Macro launches commands (" + ", ".join(ex[:3]) + ")")
    if auto and (dl or ex):
        return "malicious"
    return "suspicious"


def _pdf_name_normalize(data: bytes) -> bytes:
    return re.sub(rb"#([0-9A-Fa-f]{2})", lambda m: bytes([int(m.group(1), 16)]), data)


def _analyze_pdf(data: bytes, behaviors: list[str]) -> str:
    d = _pdf_name_normalize(data)
    js = bool(re.search(rb"/JavaScript\b|/JS\b", d))
    auto = bool(re.search(rb"/OpenAction\b|/AA\b", d))
    launch = bool(re.search(rb"/Launch\b", d))
    embedded = bool(re.search(rb"/EmbeddedFile\b", d))
    if js:
        behaviors.append("PDF contains JavaScript")
    if auto:
        behaviors.append("PDF runs an action when opened")
    if launch:
        behaviors.append("PDF can launch a program")
    if embedded:
        behaviors.append("PDF carries an embedded file")
    if (auto and (js or launch)) or launch:
        return "malicious"
    if js or embedded:
        return "suspicious"
    return "clean"


def _analyze_lnk(data: bytes, behaviors: list[str]) -> str:
    text = (data.decode("utf-16-le", "ignore") + data.decode("latin-1", "ignore")).lower().encode()
    ex, dl = _hits(text, EXECUTE), _hits(text, DOWNLOAD)
    behaviors.append("Windows shortcut (.lnk) file")
    if ex:
        behaviors.append("Shortcut runs a command (" + ", ".join(ex[:3]) + ")")
    if ex and (dl or b"http" in text or b"-enc" in text):
        return "malicious"
    return "suspicious"


def _analyze_script(data: bytes, name: str, behaviors: list[str]) -> str:
    low = data[:2 * 1024 * 1024].lower()
    dl, ex = _hits(low, DOWNLOAD), _hits(low, EXECUTE)
    behaviors.append(f"Script file ({os.path.splitext(name)[1] or 'script'})")
    if dl:
        behaviors.append("Script downloads content (" + ", ".join(dl[:3]) + ")")
    if ex:
        behaviors.append("Script launches commands (" + ", ".join(ex[:3]) + ")")
    if dl and ex:
        return "malicious"
    return "suspicious"


def _analyze_html(data: bytes, behaviors: list[str]) -> str:
    low = data[:2 * 1024 * 1024].lower()
    verdict = "clean"
    if re.search(rb"<input[^>]+type\s*=\s*[\"']?password", low):
        behaviors.append("HTML page with a password form")
        verdict = "suspicious"
    if re.search(rb"<form[^>]+action\s*=\s*[\"']?https?://", low):
        behaviors.append("Form posts to an external site")
        verdict = "suspicious"
    if re.search(rb"window\.location|location\.href|location\.replace|http-equiv\s*=\s*[\"']?refresh", low):
        behaviors.append("Redirects the browser on open")
        verdict = "suspicious"
    if b"atob(" in low or b"unescape(" in low or b"fromcharcode" in low:
        behaviors.append("Obfuscated script")
        verdict = "suspicious"
    if b"password" in low and (b"atob(" in low or b"fromcharcode" in low) and b"<form" in low:
        verdict = "malicious"
    return verdict


_RANK = {"clean": 0, "suspicious": 1, "malicious": 2}
_URL_KINDS = {"pdf", "office", "office-legacy", "lnk", "script", "html"}
# Links found in archive members during the current attachment's analysis.
_ARCHIVE_URLS: list[str] = []


def _worse(a: str, b: str) -> str:
    return a if _RANK[a] >= _RANK[b] else b


def _analyze_bytes(data: bytes, name: str, behaviors: list[str], depth: int = 0) -> tuple[str, str]:
    lname = name.lower()
    if data.startswith(b"PK\x03\x04"):
        return _analyze_zip(data, name, behaviors, depth)
    if data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        if b"\x00Attribut" in data or b"VBA" in data:
            return "office-legacy", _analyze_vba(data, behaviors)
        return "office-legacy", "clean"
    if data[:1024].lstrip().startswith(b"%PDF") or b"%PDF-" in data[:1024]:
        return "pdf", _analyze_pdf(data, behaviors)
    if data.startswith(b"L\x00\x00\x00\x01\x14\x02\x00"):
        return "lnk", _analyze_lnk(data, behaviors)
    if lname.endswith(SCRIPT_EXT):
        return "script", _analyze_script(data, name, behaviors)
    if lname.endswith((".htm", ".html", ".shtml", ".svg", ".xhtml")) or b"<html" in data[:2048].lower():
        return "html", _analyze_html(data, behaviors)
    if data.startswith(b"MZ"):
        behaviors.append("Windows executable")
        return "executable", "suspicious"
    return "other", "clean"


def _analyze_zip(data: bytes, name: str, behaviors: list[str], depth: int) -> tuple[str, str]:
    import zipfile

    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        infos = zf.infolist()[:500]
    except (zipfile.BadZipFile, ValueError, OSError, RuntimeError):
        behaviors.append("Damaged or unreadable archive")
        return "archive", "suspicious"
    names = [i.filename for i in infos]
    if any(n.lower().endswith("vbaproject.bin") for n in names):
        info = next(i for i in infos if i.filename.lower().endswith("vbaproject.bin"))
        if info.file_size <= MAX_INNER_BYTES and not info.flag_bits & 0x1:
            try:
                return "office", _analyze_vba(zf.read(info), behaviors)
            except (RuntimeError, ValueError, OSError, zipfile.BadZipFile, NotImplementedError):
                behaviors.append("Contains VBA macros (unreadable)")
                return "office", "suspicious"
        behaviors.append("Contains VBA macros")
        return "office", "suspicious"
    if "[Content_Types].xml" in names:
        verdict = "clean"
        for i in infos:
            if i.filename.lower().endswith(".rels") and i.file_size <= 1024 * 1024:
                try:
                    rel = zf.read(i).lower()
                except (RuntimeError, ValueError, OSError, zipfile.BadZipFile, NotImplementedError):
                    continue
                if b'targetmode="external"' in rel and (b"attachedtemplate" in rel or b"oleobject" in rel):
                    behaviors.append("Loads a remote template or object when opened")
                    verdict = "malicious"
        return "office", verdict
    kind, verdict = "archive", "clean"
    if any(i.flag_bits & 0x1 for i in infos):
        behaviors.append("Password-protected archive (contents hidden from scanners)")
        verdict = "suspicious"
    risky = [n for n in names if n.lower().endswith(RISKY_INNER)]
    if risky:
        behaviors.append("Archive contains runnable files: " + ", ".join(os.path.basename(n) for n in risky[:4]))
        verdict = _worse(verdict, "suspicious")
    if depth == 0:
        for i in infos[:MAX_INNER]:
            if i.is_dir() or i.flag_bits & 0x1 or i.file_size > MAX_INNER_BYTES:
                continue
            try:
                inner = zf.read(i)
            except (RuntimeError, ValueError, OSError, zipfile.BadZipFile, NotImplementedError):
                continue
            inner_beh: list[str] = []
            inner_kind, v = _analyze_bytes(inner, i.filename, inner_beh, depth + 1)
            if v != "clean":
                behaviors.extend(f"{os.path.basename(i.filename)}: {b}" for b in inner_beh[:3])
                verdict = _worse(verdict, v)
            if inner_kind in _URL_KINDS:
                _ARCHIVE_URLS.extend(_urls(inner))
    return kind, verdict


def analyze_email(raw: bytes) -> list[dict]:
    from email import policy
    from email.parser import BytesParser

    msg = BytesParser(policy=policy.default).parsebytes(raw)
    out: list[dict] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        disp = (part.get_content_disposition() or "").lower()
        if not filename and disp != "attachment":
            continue
        try:
            payload = part.get_payload(decode=True) or b""
        except Exception:  # noqa: BLE001 - malformed encodings are attacker-controlled
            continue
        if not payload:
            continue
        name = (filename or "attachment")[:200]
        behaviors: list[str] = []
        _ARCHIVE_URLS.clear()
        try:
            kind, verdict = _analyze_bytes(payload, name, behaviors)
        except (MemoryError, RecursionError):
            kind, verdict = "other", "suspicious"
            behaviors.append("Analysis ran out of resources")
        urls = _urls(payload) if kind in _URL_KINDS else list(dict.fromkeys(_ARCHIVE_URLS))[:MAX_URLS]
        out.append({
            "sha256": hashlib.sha256(payload).hexdigest(),
            "filename": name,
            "kind": kind,
            "verdict": verdict,
            "behaviors": list(dict.fromkeys(behaviors))[:12],
            "urls": urls,
        })
        if len(out) >= MAX_ATTACHMENTS:
            break
    return out


def _probe(argv: list[str]) -> dict:
    """Test hooks (argv is set only by the parent): prove the isolation holds."""
    import socket

    result: dict = {}
    if argv[0] == "--probe-network":
        host, port = argv[1], int(argv[2])
        try:
            s = socket.create_connection((host, port), timeout=2)
            s.close()
            result["connect"] = "connected"
        except OSError as exc:
            result["connect"] = f"blocked: {exc}"
        try:
            socket.getaddrinfo("example.com", 80)
            result["dns"] = "resolved"
        except OSError as exc:
            result["dns"] = f"blocked: {exc}"
        try:
            import _socket

            _socket.socket()
            result["raw_socket"] = "created"
        except (OSError, TypeError) as exc:
            result["raw_socket"] = f"blocked: {exc}"
    elif argv[0] == "--probe-cpu":
        while True:
            pass
    elif argv[0] == "--probe-write":
        try:
            with open("probe.txt", "wb") as f:
                f.write(b"x" * 10)
            result["write"] = "written"
        except OSError as exc:
            result["write"] = f"blocked: {exc}"
    return result


def main() -> int:
    isolation = _isolate()
    if len(sys.argv) > 1:
        sys.stdout.write(json.dumps({"isolation": isolation, "probe": _probe(sys.argv[1:])}))
        return 0
    raw = sys.stdin.buffer.read(MAX_INPUT + 1)[:MAX_INPUT]
    try:
        attachments = analyze_email(raw)
    except Exception as exc:  # noqa: BLE001 - report, never crash silently
        sys.stdout.write(json.dumps({"isolation": isolation, "error": type(exc).__name__, "attachments": []}))
        return 0
    sys.stdout.write(json.dumps({"isolation": isolation, "attachments": attachments}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
