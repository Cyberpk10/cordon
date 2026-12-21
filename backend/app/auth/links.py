"""Whether auth links (password reset, invite) may be echoed back in an API response.

Echoing a reset link to whoever asked for it lets anyone who knows an email address reset that
account's password. It exists only as a stand-in for email delivery in local development, so it
is gated twice: the setting must be on AND the environment must not be production.
"""

from __future__ import annotations

from app.core.config import settings


def expose_reset_link() -> bool:
    return settings.expose_auth_links and settings.environment != "production"
