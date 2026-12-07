"""Link defang (app.core.defang): every URL form comes out non-clickable, nothing else changes."""

from __future__ import annotations

import json

import pytest

from app.core.defang import DefangedJSONResponse, contains_live_url, defang_payload, defang_text, defang_url


@pytest.mark.parametrize(("text", "expected"), [
    ("https://evil.example/login", "hxxps://evil[.]example/login"),
    ("http://evil.example", "hxxp://evil[.]example"),
    ("HTTPS://Evil.Example/A", "hxxpS://Evil[.]Example/A"),
    ("ftp://files.evil.example/x", "fxp://files[.]evil[.]example/x"),
    ("http://106.15.183.184/a", "hxxp://106[.]15[.]183[.]184/a"),
    ("https://user@evil.example:8443/a.php?x=a.b", "hxxps://user@evil[.]example:8443/a.php?x=a.b"),
    ("www.evil.co.uk/path", "www[.]evil[.]co[.]uk/path"),
    ("evil.example/login.php", "evil[.]example/login.php"),
    ("Click (https://evil.example/x).", "Click (hxxps://evil[.]example/x)."),
    ("paypa1-secure.com (http://paypa1-secure.com/a)", "paypa1-secure.com (hxxp://paypa1-secure[.]com/a)"),
])
def test_urls_are_defanged(text, expected):
    assert defang_text(text) == expected
    assert not contains_live_url(defang_text(text))
    assert contains_live_url(text)


@pytest.mark.parametrize("text", [
    "bob@evil.example",
    "invoice.html",
    "Score 95.5 of 100. Next steps",
    "e.g. v1.2/3",
    "The sender domain paypa1-secure.com is a look-alike",
    "",
])
def test_non_urls_untouched(text):
    assert defang_text(text) == text
    assert not contains_live_url(text)


@pytest.mark.parametrize("text", [
    "https://evil.example/a?u=https://other.example/b",
    "see www.evil.example/x and http://a.b.c/d",
    "hxxps://evil[.]example/a?u=x.com/y",
])
def test_idempotent(text):
    once = defang_text(text)
    assert defang_text(once) == once


def test_defang_url_brackets_a_bare_host():
    assert defang_url("evil.example") == "evil[.]example"
    assert defang_url("evil[.]example") == "evil[.]example"


def test_payload_defangs_strings_except_cordon_url_keys():
    payload = {
        "evidence": ["link to https://evil.example/x"],
        "nested": {"narrative": "go to www.evil.example/a", "n": 3, "ok": True, "none": None},
        "interstitial_url": "https://aegis-backend-zbcr.onrender.com/r/abc",
        "screenshot_url": "/api/detonation/1/screenshot",
    }
    out = defang_payload(payload)
    assert out["evidence"] == ["link to hxxps://evil[.]example/x"]
    assert out["nested"] == {"narrative": "go to www[.]evil[.]example/a", "n": 3, "ok": True, "none": None}
    assert out["interstitial_url"] == payload["interstitial_url"]
    assert out["screenshot_url"] == payload["screenshot_url"]


def test_json_response_class_defangs():
    body = json.loads(DefangedJSONResponse({"x": ["http://evil.example/a"]}).body)
    assert body == {"x": ["hxxp://evil[.]example/a"]}
