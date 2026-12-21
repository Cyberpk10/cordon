"""Regression tests for the two serious findings in the Cordon security review.

1. POST /api/auth/password-reset/request used to return the reset link in the response body,
   so anyone who knew an email address could reset that account's password (unauthenticated
   account takeover). It must only ever be returned in local development, never in production.

2. A client-supplied X-Forwarded-For must not let a caller pick its own rate-limit bucket.
"""

from __future__ import annotations

from app.core.config import settings

_PASSWORD = "Str0ngTestPassw0rd!"


def _signup(client, email):
    r = client.post(
        "/api/auth/signup",
        json={"account_name": "Victim Co", "email": email, "password": _PASSWORD},
    )
    assert r.status_code == 200, r.text


def test_reset_link_not_in_response_by_default(client, monkeypatch):
    monkeypatch.setattr(settings, "expose_auth_links", False)
    _signup(client, "victim@example.com")

    r = client.post("/api/auth/password-reset/request", json={"email": "victim@example.com"})

    assert r.status_code == 200
    assert r.json()["reset_link"] is None


def test_reset_link_never_in_response_in_production_even_if_flag_on(client, monkeypatch):
    monkeypatch.setattr(settings, "expose_auth_links", True)
    monkeypatch.setattr(settings, "environment", "production")
    _signup(client, "victim2@example.com")

    r = client.post(
        "/api/auth/password-reset/request",
        json={"email": "victim2@example.com"},
        headers={"X-Forwarded-Proto": "https"},
    )

    assert r.status_code == 200
    assert r.json()["reset_link"] is None


def test_reset_request_sends_email_to_the_account_owner(client, monkeypatch):
    sent = []
    monkeypatch.setattr(
        "app.api.routes.auth.send_user_email",
        lambda to, *, subject, text: sent.append((to, subject, text)),
    )
    monkeypatch.setattr(settings, "expose_auth_links", False)
    _signup(client, "victim3@example.com")

    client.post("/api/auth/password-reset/request", json={"email": "victim3@example.com"})
    client.post("/api/auth/password-reset/request", json={"email": "nobody@example.com"})

    assert len(sent) == 1
    assert sent[0][0] == "victim3@example.com"
    assert "/reset-password?token=" in sent[0][2]


def test_spoofed_x_forwarded_for_cannot_dodge_the_login_rate_limit(client):
    # One real proxy hop: the trusted entry is the LAST one. The attacker varies only the
    # left-hand (client-supplied) part, so every request is the same bucket and gets limited.
    codes = []
    for i in range(30):
        r = client.post(
            "/api/auth/login",
            json={"email": f"x{i}@example.com", "password": "wrong-password-123"},
            headers={"X-Forwarded-For": f"203.0.113.{i + 1}, 198.51.100.7"},
        )
        codes.append(r.status_code)

    assert 429 in codes
    assert codes.count(401) <= 10


def test_client_ip_uses_the_entry_a_trusted_proxy_appended():
    from starlette.requests import Request

    from app.core.client_ip import client_ip

    def req(xff):
        headers = [(b"x-forwarded-for", xff.encode())] if xff else []
        return Request({"type": "http", "headers": headers, "client": ("10.0.0.1", 1234)})

    assert client_ip(req("6.6.6.6, 198.51.100.7")) == "198.51.100.7"
    assert client_ip(req("198.51.100.7")) == "198.51.100.7"
    assert client_ip(req(None)) == "10.0.0.1"
