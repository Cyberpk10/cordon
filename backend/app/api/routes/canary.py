"""Public canary trip endpoint: GET/HEAD /v1/canary/{token}. No auth.

Every request gets the same answer, whatever the token: a 42-byte 1x1 transparent GIF with the same
headers. A tripper learns nothing, the canary inventory is never reachable from here, and
tokens can't be enumerated. The only work a hit causes is recording it (app.deception.service)
and, at most once per canary per CANARY_ALERT_EMAIL_MINUTES, an alert email to the account's own
admins, sent after the response. Nothing is ever sent back to, or requested from, the source.
Rate-limited per IP (CANARY_TRIP_RATE_LIMIT); over the limit is a bare 429."""

from __future__ import annotations

import base64
import logging

from fastapi import APIRouter, BackgroundTasks, Depends, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.core.client_ip import client_ip
from app.auth.rate_limit import limiter
from app.core.config import settings
from app.db.session import get_db
from app.deception.service import deliver_alert, record_http_trip

log = logging.getLogger(__name__)

router = APIRouter(prefix="/v1/canary", include_in_schema=False)

PIXEL = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")
HEADERS = {
    "Cache-Control": "no-store, max-age=0",
    "X-Robots-Tag": "noindex, nofollow",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'",
}


def pixel_response(background: BackgroundTasks | None = None) -> Response:
    return Response(content=PIXEL, media_type="image/gif", headers=HEADERS, background=background)


@router.api_route("/{token}", methods=["GET", "HEAD"])
# shared_limit: one bucket per IP across every token (limit() would bucket per path, so an
# enumerator trying many tokens would never hit it).
@limiter.shared_limit(lambda: settings.canary_trip_rate_limit, scope="canary_trip")
def trip(request: Request, token: str, background: BackgroundTasks, db: Session = Depends(get_db)) -> Response:
    alert = None
    try:
        alert = record_http_trip(
            db, token,
            ip=client_ip(request),
            forwarded_for=request.headers.get("x-forwarded-for"),
            user_agent=request.headers.get("user-agent"),
            referer=request.headers.get("referer"),
        )
        db.commit()
    except Exception:  # noqa: BLE001 - the tripper must see the same pixel whatever happened
        log.exception("Recording a canary trip failed")
        db.rollback()
        alert = None
    if alert is not None:
        background.add_task(deliver_alert, *alert)
    return pixel_response(background)
