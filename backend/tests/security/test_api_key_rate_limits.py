"""Rate limits on the API-key routes (/v1/analyze/email, /v1/assistant, /v1/remediation/*).

A live pentest sent 30 rapid unauthenticated requests and got 30 401s: the per-key limits on
these routes never saw them, because get_api_key raises before slowapi's decorator runs. Failed
authentication is now counted per real client IP (app.core.client_ip) inside get_api_key, and a
valid key is only ever held to its own per-key quota.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from app.auth.rate_limit import TOO_MANY_REQUESTS_DETAIL
from app.core.client_ip import client_ip
from app.main import app

MINIMAL_EMAIL = "Subject: hi\n\nhello"


@pytest.fixture()
def api_key(authed_client) -> str:
    resp = authed_client.post("/v1/keys", json={"name": "Gmail add-on"})
    assert resp.status_code == 201, resp.text
    return resp.json()["key"]


def _post(path: str, key: str | None = None, headers: dict | None = None, json: dict | None = None):
    c = TestClient(app)
    h = dict(headers or {})
    if key is not None:
        h["Authorization"] = f"Bearer {key}"
    return c.post(path, json=json if json is not None else {"raw_email": MINIMAL_EMAIL}, headers=h)


def _assert_minimal_429(resp):
    assert resp.status_code == 429
    assert resp.json() == {"detail": TOO_MANY_REQUESTS_DETAIL}
    assert int(resp.headers["Retry-After"]) >= 1
    # Nothing about the limit, the key or the scope leaks into the response.
    assert "minute" not in resp.text and "30" not in resp.text


@pytest.mark.parametrize(
    "path",
    ["/v1/analyze/email", "/v1/assistant", "/v1/remediation/inbound", "/v1/remediation/heartbeat"],
)
def test_thirty_failed_auths_per_ip_then_429(path):
    for i in range(30):
        assert _post(path, key=f"cdn_not-a-real-key-{i}").status_code == 401
    _assert_minimal_429(_post(path, key="cdn_not-a-real-key-31"))


def test_missing_and_malformed_keys_count_too():
    for i in range(15):
        assert _post("/v1/analyze/email").status_code == 401  # no Authorization header
        assert _post("/v1/analyze/email", key=f"jwt-looking-{i}").status_code == 401  # wrong shape
    _assert_minimal_429(_post("/v1/analyze/email"))


def test_failures_share_one_bucket_across_v1_routes():
    for i in range(30):
        path = "/v1/analyze/email" if i % 2 else "/v1/remediation/heartbeat"
        assert _post(path, key=f"cdn_bad-{i}").status_code == 401
    _assert_minimal_429(_post("/v1/assistant", key="cdn_bad-last"))


def test_valid_key_is_not_punished_for_its_ips_failures(api_key):
    for i in range(31):
        _post("/v1/analyze/email", key=f"cdn_attacker-{i}")
    assert _post("/v1/analyze/email", key="cdn_attacker-x").status_code == 429
    # Same IP, real key: only its own per-key quota applies.
    assert _post("/v1/analyze/email", key=api_key).status_code == 200


def test_valid_key_within_quota_is_normal_then_its_own_quota_applies(api_key):
    for _ in range(30):
        assert _post("/v1/analyze/email", key=api_key).status_code == 200
    _assert_minimal_429(_post("/v1/analyze/email", key=api_key))


def test_rotating_a_spoofed_forwarded_for_does_not_escape_the_limit():
    for i in range(30):
        spoof = {"X-Forwarded-For": f"10.66.{i}.1, 198.51.100.9"}
        assert _post("/v1/analyze/email", key=f"cdn_bad-{i}", headers=spoof).status_code == 401
    _assert_minimal_429(
        _post("/v1/analyze/email", key="cdn_bad-x", headers={"X-Forwarded-For": "10.99.0.1, 198.51.100.9"})
    )


def test_distinct_cloudflare_client_ips_get_separate_buckets():
    for i in range(31):
        _post("/v1/analyze/email", key=f"cdn_bad-{i}", headers={"CF-Connecting-IP": "203.0.113.1"})
    assert _post("/v1/analyze/email", key="cdn_bad", headers={"CF-Connecting-IP": "203.0.113.1"}).status_code == 429
    assert _post("/v1/analyze/email", key="cdn_bad", headers={"CF-Connecting-IP": "203.0.113.2"}).status_code == 401


def test_login_limit_ignores_a_rotating_spoofed_forwarded_for(client):
    body = {"email": "nobody@example.com", "password": "wrong-password"}
    for i in range(10):
        resp = client.post("/api/auth/login", json=body, headers={"X-Forwarded-For": f"10.1.{i}.1, 198.51.100.9"})
        assert resp.status_code == 401
    over = client.post("/api/auth/login", json=body, headers={"X-Forwarded-For": "10.2.0.1, 198.51.100.9"})
    _assert_minimal_429(over)


# ---- client_ip resolution ----------------------------------------------------------------------


def _request(headers: dict[str, str], peer: str | None = "192.0.2.10") -> Request:
    scope = {
        "type": "http",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
        "client": (peer, 1234) if peer else None,
    }
    return Request(scope)


def test_client_ip_prefers_cloudflare_header():
    assert client_ip(_request({"CF-Connecting-IP": "203.0.113.5", "X-Forwarded-For": "1.1.1.1, 2.2.2.2"})) == "203.0.113.5"


def test_client_ip_takes_the_rightmost_forwarded_for_entry():
    assert client_ip(_request({"X-Forwarded-For": "6.6.6.6, 7.7.7.7, 198.51.100.9"})) == "198.51.100.9"


def test_client_ip_skips_garbage_and_normalizes():
    assert client_ip(_request({"CF-Connecting-IP": "not-an-ip", "X-Forwarded-For": "junk"})) == "192.0.2.10"
    assert client_ip(_request({"CF-Connecting-IP": " 2001:DB8::1 "})) == "2001:db8::1"


def test_client_ip_falls_back_to_the_peer():
    assert client_ip(_request({})) == "192.0.2.10"
    assert client_ip(_request({}, peer=None)) == "unknown"
