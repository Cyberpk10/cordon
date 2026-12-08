"""Pure helpers: canary tokens, fake credential values, config snippets, plus-address
suggestions, and link-preview bot detection. No DB, no network.

Credential canaries are fake: random strings shaped like an AWS access key or an API token,
registered nowhere, so they can't authenticate to anything."""

from __future__ import annotations

import re
import secrets
import string

_B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
_SECRET_ALPHABET = string.ascii_letters + string.digits + "/+"
_ALNUM = string.ascii_letters + string.digits

CANARY_TYPES = ("url", "cred_string", "honeytoken_address", "decoy_doc")
CRED_FORMATS = ("aws", "api_token")
DOC_FORMATS = ("docx", "html")
# Types whose token is reachable at GET /v1/canary/{token}. A honeytoken address has a token
# too (it's the row's unique handle) but no trip URL: hitting it answers like an unknown token.
HTTP_TRIP_TYPES = frozenset({"url", "cred_string", "decoy_doc"})

AWS_KEY_RE = re.compile(r"^AKIA[A-Z2-7]{16}$")
# Deliberately narrower than RFC 5322: no "*", "%" or "?" so nothing reads as a wildcard.
EMAIL_RE = re.compile(r"^[A-Za-z0-9._+'-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")


def new_token() -> str:
    return secrets.token_urlsafe(16)  # 128 bits


def _pick(alphabet: str, n: int) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


def fake_aws_keypair() -> tuple[str, str]:
    return "AKIA" + _pick(_B32, 16), _pick(_SECRET_ALPHABET, 40)


def fake_api_token() -> str:
    return "sk_live_" + _pick(_ALNUM, 32)


def trip_url(base: str, token: str) -> str:
    return f"{base.rstrip('/')}/v1/canary/{token}"


def credential_snippet(fmt: str, value: str, secret: str | None, url: str) -> str:
    """Text the admin plants (a config file, a wiki page, a password manager note). Its
    endpoint line points at the trip URL, so a tool that tries the credential trips it."""
    if fmt == "aws":
        return (
            "[backup-prod]\n"
            f"aws_access_key_id = {value}\n"
            f"aws_secret_access_key = {secret}\n"
            "region = us-east-1\n"
            f"endpoint_url = {url}\n"
        )
    return f"API_BASE_URL={url}\nAPI_TOKEN={value}\n"


_PLUS_TAGS = ("billing", "finance", "invoices", "payroll", "accounts", "hr", "legal", "ops")


def suggest_plus_address(mailbox: str) -> str | None:
    """A decoy built on the owner's mailbox (local+tag@domain): Gmail delivers it to the same
    inbox with the decoy visible in To/Delivered-To, so no new mailbox is needed."""
    if "@" not in (mailbox or ""):
        return None
    local, domain = mailbox.strip().lower().split("@", 1)
    local = local.split("+", 1)[0]
    return f"{local}+{secrets.choice(_PLUS_TAGS)}{secrets.randbelow(900) + 100}@{domain}"


# Link previewers and scanners that fetch a URL as soon as it's posted somewhere. Their trips
# are still recorded and alerted (the URL was posted somewhere it shouldn't be), but labeled.
_BOT_UA = re.compile(
    r"slackbot|slack-imgproxy|googlebot|google-safety|googleimageproxy|facebookexternalhit|"
    r"twitterbot|linkedinbot|discordbot|telegrambot|whatsapp|skypeuripreview|"
    r"microsoft office|ms-office|microsoftpreview|bingpreview|bingbot|teams|outlook|"
    r"safelinks|proofpoint|mimecast|barracuda|urldefense|applebot|yahoo! slurp|"
    r"curl/|wget/|python-requests|python-httpx|go-http-client|headlesschrome|bot\b|spider|crawler",
    re.IGNORECASE,
)


def looks_automated(user_agent: str | None) -> bool:
    return bool(user_agent) and bool(_BOT_UA.search(user_agent or ""))


def clip(value: str | None, n: int = 512) -> str | None:
    if value is None:
        return None
    value = value.replace("\x00", "")
    return value[:n] if value else None
