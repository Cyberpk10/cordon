"""Defang URLs in display text so Cordon never emits a live, clickable attacker link. Pure.

    https://evil.example/login  ->  hxxps://evil[.]example/login
    www.evil.example/x          ->  www[.]evil[.]example/x
    evil.example/login          ->  evil[.]example/login

The host is broken (dots bracketed) and the scheme mangled, so neither a browser, a mail client's
auto-linker nor a copy-paste lands on the attacker's page. Email addresses and bare domains with no
path are left alone (they're shown as sender/domain facts and no client auto-links a bracketed
host anyway). `defang_text` is idempotent: running it on already-defanged text changes nothing.

`DefangedJSONResponse` is the app's default response class: every string in a JSON response is
passed through `defang_text`, except values under keys in `RAW_URL_KEYS` or ending in `_url`
(Cordon's own links: the interstitial, screenshots, the app). So attacker URLs must never be put
under such a key; the "links never live" integration test checks real responses. Stored rows
stay raw (detonation and campaign indicators need the real URL); only output is defanged.
"""

from __future__ import annotations

import re
from typing import Any

from fastapi.responses import JSONResponse

_TRAILING = ".,;:!?)]}'\""
_URL_CHARS = r"[^\s<>\"'`]+"

_PATTERN = re.compile(
    r"(?P<scheme>\b(?:https?|ftps?)://" + _URL_CHARS + r")"
    r"|(?P<fanged>\b(?:hxxps?|fxps?)\[?://\]?" + _URL_CHARS + r")"
    r"|(?P<www>(?<![\w.\-/@\[])www\." + _URL_CHARS + r")"
    r"|(?P<bare>(?<![\w.\-/@\[\]:])(?:[a-z0-9-]{1,63}\.)+[a-z]{2,24}/" + r"[^\s<>\"'`]*)",
    re.IGNORECASE,
)
_HOST_DOT = re.compile(r"(?<!\[)\.(?!\])")


def _defang_host(host: str) -> str:
    return _HOST_DOT.sub("[.]", host)


def _split_host(rest: str) -> tuple[str, str]:
    m = re.match(r"[^/?#]*", rest)
    end = m.end() if m else 0
    return rest[:end], rest[end:]


def _strip_trailing(s: str) -> tuple[str, str]:
    i = len(s)
    while i > 0 and s[i - 1] in _TRAILING:
        i -= 1
    return s[:i], s[i:]


def _scheme(s: str) -> str:
    low = s.lower()
    if low.startswith("http"):
        return "hxxp" + s[4:]
    if low.startswith("ftp"):
        return "fxp" + s[3:]
    return s


_BARE_HOST = re.compile(r"^[A-Za-z0-9.\-]+(?::\d+)?(?:[/?#].*)?$")


def defang_url(url: str) -> str:
    """One URL or bare host to its defanged form (a bare host's dots are bracketed too)."""
    if not url:
        return url
    out = defang_text(url)
    if out == url and "://" not in url and _BARE_HOST.match(url):
        host, path = _split_host(url)
        return _defang_host(host) + path
    return out


def _replace(m: re.Match[str]) -> str:
    text, tail = _strip_trailing(m.group(0))
    if not text:
        return m.group(0)
    if m.group("scheme") or m.group("fanged"):
        scheme, sep, rest = text.partition("://")
        if not sep:  # "hxxps[://]..." style: already defanged
            return text + tail
        host, path = _split_host(rest)
        return _scheme(scheme) + "://" + _defang_host(host) + path + tail
    host, path = _split_host(text)
    return _defang_host(host) + path + tail


def defang_text(text: str) -> str:
    if not text or ("." not in text and "://" not in text):
        return text
    return _PATTERN.sub(_replace, text)


def contains_live_url(text: str) -> bool:
    """True if `text` holds a URL that defang_text would still change."""
    return isinstance(text, str) and defang_text(text) != text


# plant_value: a canary snippet Cordon generated (app.deception), which embeds its own trip URL.
RAW_URL_KEYS = frozenset({"interstitial_url", "screenshot_url", "report_url", "app_url", "plant_value"})


def _raw_key(key: str) -> bool:
    return key in RAW_URL_KEYS or key.endswith("_url")


def defang_payload(value: Any, _key: str | None = None) -> Any:
    """Recursively defang every string in a JSON-ready value (see module docstring)."""
    if isinstance(value, str):
        return value if (_key is not None and _raw_key(_key)) else defang_text(value)
    if isinstance(value, dict):
        return {k: (v if isinstance(k, str) and _raw_key(k) else defang_payload(v)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [defang_payload(v) for v in value]
    return value


class DefangedJSONResponse(JSONResponse):
    def render(self, content: Any) -> bytes:
        return super().render(defang_payload(content))
